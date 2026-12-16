/* Bounded proofs for the RFC 9112 framing helpers of femu_wire.c: memory safety for every byte string up to a few
 * bytes, and the properties the request parser relies on. Run by `make verify-http1-framing`. */
#include <assert.h>
#include "femu_wire.h"
#include "femu_wire.c"

#define SHORT 6U

size_t nondet_size(void);
uint8_t nondet_u8(void);

static bool is_ows(uint8_t c) { return c == (uint8_t)' ' || c == (uint8_t)'\t'; }

/* RFC 9110 section 5.6.2. Keep both the DFA and witness domain independent of the parser. */
static bool rfc_tchar(uint8_t c) {
  return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
         c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == 39U || c == '*' ||
         c == '+' || c == '-' || c == '.' || c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
}

/* Content-Length = 1*DIGIT with any leading zeros: every short string is taken exactly when it is all digits, with
 * its decimal value. */
void proof_content_length(void) {
  uint8_t bytes[5];
  size_t len = nondet_size();
  __CPROVER_assume(len <= sizeof(bytes));
  uint64_t value = 0xA5A5ULL;
  bool ok = http1_parse_content_length(femu_slice_from_bytes(bytes, len), &value);
  bool digits = len > 0U;
  uint64_t expected = 0ULL;
  for (size_t i = 0U; i < len; i++) {
    digits &= bytes[i] >= (uint8_t)'0' && bytes[i] <= (uint8_t)'9';
    expected = expected * 10ULL + (uint64_t)(uint8_t)(bytes[i] - (uint8_t)'0');
  }
  assert(ok == digits);
  assert(ok ? value == expected : value == 0xA5A5ULL);
}

/* The 64-bit boundary, behind any number of leading zeros up to four: 2^64 - 1 is taken, 2^64 and a twenty-first
 * significant digit are refused. */
void proof_content_length_limit(void) {
  static const char max[] = "18446744073709551615";
  uint8_t bytes[4U + sizeof(max)];
  size_t zeros = nondet_size();
  __CPROVER_assume(zeros <= 4U);
  for (size_t i = 0U; i < zeros; i++) bytes[i] = (uint8_t)'0';
  for (size_t i = 0U; i + 1U < sizeof(max); i++) bytes[zeros + i] = (uint8_t)max[i];
  size_t len = zeros + sizeof(max) - 1U;
  uint64_t value = 0U;
  assert(http1_parse_content_length(femu_slice_from_bytes(bytes, len), &value) && value == UINT64_MAX);
  bytes[len - 1U] = (uint8_t)'6';
  assert(!http1_parse_content_length(femu_slice_from_bytes(bytes, len), &value));
  bytes[len - 1U] = (uint8_t)'5';
  bytes[len] = (uint8_t)'0';
  assert(!http1_parse_content_length(femu_slice_from_bytes(bytes, len + 1U), &value));
}

/* Transfer-Encoding list: empty elements are ignored; `last` is set by the last non-empty element only. */
void proof_transfer_codings(void) {
  uint8_t bytes[SHORT + 3U];
  size_t len = nondet_size();
  __CPROVER_assume(len <= sizeof(bytes));
  /* Quoted strings and transfer parameters have their own proofs below. Nesting their loops inside the list loop made
   * this proof run for hours, so the list is checked over bytes that hold neither a DQUOTE nor a `;`, where those loops
   * run at most once and the Makefile bounds them so (the unwinding assertions confirm the bound). */
  for (size_t i = 0U; i < len; i++) __CPROVER_assume(bytes[i] != (uint8_t)'"' && bytes[i] != (uint8_t)';');
  bool last = nondet_size() != 0U;
  bool before = last;
  bool invalid = false;
  size_t count = http1_transfer_codings(femu_slice_from_bytes(bytes, len), &last, &invalid);
  size_t commas = 0U;
  bool non_ows = false;
  for (size_t i = 0U; i < len; i++) {
    commas += bytes[i] == (uint8_t)',';
    non_ows |= bytes[i] != (uint8_t)',' && !is_ows(bytes[i]);
  }
  assert(count <= commas + 1U);
  /* The exact list: split at every comma, trim OWS, drop empty elements (RFC 9110 section 5.6.1); `last` is whether
   * the last element left is `chunked` in any case, so `chunked,x` holds two elements and does not end in chunked.
   * The specification reads each element as a match of "chunked" byte by byte, without indexing the input. */
  size_t spec_count = 0U;
  bool spec_last = before;
  bool spec_invalid = false;
  size_t matched = 0U;
  bool content = false;
  bool broken = false;
  bool gap = false;
  bool elem_bad = false;
  for (size_t i = 0U; i <= len; i++) {
    if (i == len || bytes[i] == (uint8_t)',') {
      if (content) {
        if (spec_last) spec_invalid = true;
        if (elem_bad) spec_invalid = true;
        spec_count++;
        spec_last = !broken && matched == 7U;
      }
      matched = 0U;
      content = false;
      broken = false;
      gap = false;
      elem_bad = false;
    } else if (is_ows(bytes[i])) {
      gap = content;
    } else {
      uint8_t lower = bytes[i] >= (uint8_t)'A' && bytes[i] <= (uint8_t)'Z' ? (uint8_t)(bytes[i] + 32U) : bytes[i];
      broken |= gap || matched >= 7U || lower != (uint8_t)"chunked"[matched < 7U ? matched : 0U];
      elem_bad |= gap || !rfc_tchar(bytes[i]);
      matched += matched < 7U ? 1U : 0U;
      content = true;
    }
  }
  assert(count == spec_count);
  assert(last == spec_last);
  assert(invalid == spec_invalid);
  /* A coding after a `chunked` from an earlier field line is an error (RFC 9112 section 6.1). */
  if (before && count >= 1U) assert(invalid);
  assert((count == 0U) == !non_ows);
  if (count == 0U) assert(last == before);
  if (len >= 7U && bytes[len - 7U] == 'c' && bytes[len - 6U] == 'h' && bytes[len - 5U] == 'u' &&
      bytes[len - 4U] == 'n' && bytes[len - 3U] == 'k' && bytes[len - 2U] == 'e' && bytes[len - 1U] == 'd') {
    bool tail_starts = len == 7U || bytes[len - 8U] == (uint8_t)',' || is_ows(bytes[len - 8U]);
    if (tail_starts) {
      bool lone = true;
      for (size_t i = len - 7U; i > 0U && bytes[i - 1U] != (uint8_t)','; i--) lone &= is_ows(bytes[i - 1U]);
      if (lone) assert(last && count >= 1U);
    }
  }
}

/* The full list parser, quoted strings and parameters included, over short inputs: memory safety, and an opening
 * DQUOTE that never closes marks the list invalid. */
void proof_transfer_codings_quoted(void) {
  uint8_t bytes[SHORT];
  size_t len = nondet_size();
  __CPROVER_assume(len <= sizeof(bytes));
  bool last = false;
  bool invalid = false;
  size_t count = http1_transfer_codings(femu_slice_from_bytes(bytes, len), &last, &invalid);
  assert(count <= len);
  size_t quotes = 0U;
  for (size_t i = 0U; i < len; i++) quotes += bytes[i] == (uint8_t)'"';
  if (quotes == 1U) assert(invalid);
}

/* Structured quoted-comma witness (7+ bytes, beyond the 6-byte exhaustive proof above): a valid coding with a
 * quoted parameter containing a comma (`c;p=","` with symbolic tchar names and an optional trailing `,chunked`)
 * is parsed as one coding (or two with `,chunked`), never split at the quoted comma, and stays valid. */
void proof_transfer_codings_quoted_comma(void) {
  uint8_t c_name = nondet_u8();
  uint8_t p_name = nondet_u8();
  uint8_t q_inner = nondet_u8();
  __CPROVER_assume(rfc_tchar(c_name) && rfc_tchar(p_name));
  __CPROVER_assume(q_inner == (uint8_t)',' || q_inner == (uint8_t)';' || rfc_tchar(q_inner));
  uint8_t bytes[15];
  bytes[0] = c_name;
  bytes[1] = (uint8_t)';';
  bytes[2] = p_name;
  bytes[3] = (uint8_t)'=';
  bytes[4] = (uint8_t)'"';
  bytes[5] = q_inner;
  bytes[6] = (uint8_t)'"';
  bool with_chunked = nondet_size() != 0U;
  size_t len = 7U;
  if (with_chunked) {
    static const char tail[] = ",chunked";
    for (size_t i = 0U; i < 8U; i++) bytes[7U + i] = (uint8_t)tail[i];
    len = 15U;
  }
  bool last = false;
  bool invalid = false;
  size_t count = http1_transfer_codings(femu_slice_from_bytes(bytes, len), &last, &invalid);
  assert(!invalid);
  assert(count == (with_chunked ? 2U : 1U));
  assert(last == with_chunked);
}

/* A coding list with a final `chunked` after other codings, no Content-Length and HTTP/1.1 is answered 501. */
void proof_unsupported_coding(void) {
  bool absolute = nondet_u8() != 0;
  uint8_t slot = femu_http1_host_slot(absolute);
  assert(slot == (absolute ? 1 : 0));
  size_t count = nondet_size();
  bool last = nondet_size() != 0U;
  bool invalid = nondet_size() != 0U;
  bool cl = nondet_size() != 0U;
  uint8_t minor = (uint8_t)nondet_size();
  bool unsupported = femu_http1_unsupported_coding(count, last, invalid, cl, minor);
  assert(unsupported == (minor == 1U && !cl && !invalid && last && count >= 2U));
}

/* Transfer parameters (RFC 9112 section 7) need a value: a bare `;name` is refused, `;name=value` with token characters
 * is taken, and anything accepted ends inside a value. */
void proof_transfer_parameters(void) {
  uint8_t bytes[SHORT];
  size_t len = nondet_size();
  __CPROVER_assume(len <= sizeof(bytes));
  bool ok = http1_parameters_valid(bytes, len, true);
  if (len == 0U) assert(ok);
  if (ok && len > 0U) {
    bool equals = false;
    for (size_t i = 0U; i < len; i++) equals |= bytes[i] == (uint8_t)'=';
    assert(equals);
    assert(!is_ows(bytes[len - 1U]) && bytes[len - 1U] != (uint8_t)';' && bytes[len - 1U] != (uint8_t)'=');
  }
  if (len >= 2U && bytes[0] == (uint8_t)';') {
    bool tokens = true;
    for (size_t i = 1U; i < len; i++) tokens &= rfc_tchar(bytes[i]);
    if (tokens) assert(!ok);
  }
  if (len >= 4U && bytes[0] == (uint8_t)';') {
    bool shape = true;
    size_t equals = 0U;
    for (size_t i = 1U; i < len; i++) {
      if (bytes[i] == (uint8_t)'=') {
        equals++;
        shape &= i != 1U && i + 1U < len;
      } else {
        shape &= rfc_tchar(bytes[i]);
      }
    }
    if (shape && equals == 1U) assert(ok);
  }
}

/* A quoted-string ends at a DQUOTE inside the input and holds no CTL other than HTAB. */
void proof_quoted_string(void) {
  uint8_t bytes[SHORT];
  size_t len = nondet_size();
  __CPROVER_assume(len >= 1U && len <= sizeof(bytes));
  __CPROVER_assume(bytes[0] == (uint8_t)'"');
  size_t end = http1_quoted_string_end(bytes, len, 0U);
  if (end != 0U) {
    assert(end >= 2U && end <= len && bytes[end - 1U] == (uint8_t)'"');
    for (size_t i = 1U; i + 1U < end; i++) {
      assert(bytes[i] >= 0x20U || bytes[i] == (uint8_t)'\t');
      assert(bytes[i] != 0x7FU);
    }
  }
  /* The empty string and a plain one are taken. */
  if (len >= 2U && bytes[1] == (uint8_t)'"') assert(end == 2U);
}

/* chunk-ext: every accepted string starts with an extension, ends inside a name or value, and holds no CTL other than
 * HTAB; `;name` and `;name=value` with token characters are always accepted. */
void proof_chunk_ext(void) {
  uint8_t bytes[SHORT];
  size_t len = nondet_size();
  __CPROVER_assume(len <= sizeof(bytes));
  bool ok = http1_parameters_valid(bytes, len, false);
  if (len == 0U) assert(ok);
  if (ok && len > 0U) {
    size_t first = 0U;
    while (first < len && is_ows(bytes[first])) first++;
    assert(first < len && bytes[first] == (uint8_t)';');
    assert(!is_ows(bytes[len - 1U]) && bytes[len - 1U] != (uint8_t)';' && bytes[len - 1U] != (uint8_t)'=');
    for (size_t i = 0U; i < len; i++) {
      assert(bytes[i] >= 0x20U || bytes[i] == (uint8_t)'\t');
      assert(bytes[i] != 0x7FU && bytes[i] != (uint8_t)'\r' && bytes[i] != (uint8_t)'\n');
    }
  }
  if (len >= 2U && bytes[0] == (uint8_t)';') {
    bool tokens = true;
    size_t equals = 0U;
    for (size_t i = 1U; i < len; i++) {
      if (bytes[i] == (uint8_t)'=') {
        equals++;
        tokens &= i != 1U && i + 1U < len;
      } else {
        tokens &= rfc_tchar(bytes[i]);
      }
    }
    if (tokens && equals <= 1U) assert(ok);
  }
}

/* absolute-form: the authority and origin-form lie inside the target, the authority holds no `@`, and the origin-form
 * starts with `/` or a query that needs a slash prefix. */
void proof_absolute_form(void) {
  uint8_t bytes[SHORT + 8U];
  size_t len = nondet_size();
  __CPROVER_assume(len <= sizeof(bytes));
  femu_slice_t authority = {0};
  femu_slice_t origin = {0};
  bool ok = http1_absolute_form(bytes, len, &authority, &origin);
  if (ok) {
    assert(len >= 7U);
    assert(authority.ptr >= bytes + 7U && authority.ptr + authority.len <= bytes + len);
    for (size_t i = 0U; i < authority.len; i++) {
      assert(authority.ptr[i] != (uint8_t)'@' && authority.ptr[i] != (uint8_t)'/' && authority.ptr[i] != (uint8_t)'?');
    }
    assert(origin.len >= 1U && (origin.ptr[0] == (uint8_t)'/' || origin.ptr[0] == (uint8_t)'?'));
    if (authority.ptr + authority.len < bytes + len) {
      assert(origin.ptr == authority.ptr + authority.len && origin.ptr + origin.len == bytes + len);
    } else {
      assert(origin.len == 1U);
    }
  }
  if (len >= 8U && bytes[0] == 'h' && bytes[1] == 't' && bytes[2] == 't' && bytes[3] == 'p' && bytes[4] == ':' &&
      bytes[5] == '/' && bytes[6] == '/' && bytes[len - 1U] == '/') {
    bool plain = true;
    for (size_t i = 7U; i + 1U < len; i++) plain &= bytes[i] >= 'a' && bytes[i] <= 'z';
    if (plain) assert(ok && origin.len == 1U && authority.len == len - 8U);
  }
}

/* Model the standard library functions missing from CBMC on macOS. */
void *memchr(const void *bytes, int value, size_t count) {
  const unsigned char *start = bytes;
  for (size_t i = 0U; i < count; i++) {
    if (start[i] == (unsigned char)value) return (void *)(start + i);
  }
  return NULL;
}

size_t strlen(const char *text) {
  size_t n = 0U;
  while (text[n] != '\0') n++;
  return n;
}
