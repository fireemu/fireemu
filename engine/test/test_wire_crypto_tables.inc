/* The precomputed tables and constants of femu_crypto.c and femu_wire.c against slow references that share no code with
   them: CRC-32C against the proved one-bit step, R and R^2 mod n against 128k doublings, and the HPACK Huffman decoder
   against a walk of the code tree one bit at a time. test/test_main.c includes this file; the suites are listed in
   FEMU_TEST_SUITES_WIRE_CRYPTO and in test/suites/10-core.suite. */

#include "femu_crypto.h"
#include "femu_wire.h"
#include "femu_ws.h"
#include "femu_simd_scan.h"

typedef struct {
  uint32_t code;
  uint8_t nbits;
} hpack_huff_sym_t; /* as in femu_wire.c, for the included tables */

#include "../native/crypto/femu_crc32c_table.inc"
#include "../native/wire/femu_hpack_huffman_tables.inc"

#define FEMU_TEST_SUITES_WIRE_CRYPTO(X) \
  X(test_crc32c_tables_and_paths)       \
  X(test_ws_unmask_boundaries)          \
  X(test_http_crlf_and_utf8_controls)   \
  X(test_rsa_montgomery_constants)      \
  X(test_hpack_huffman_index_tables)    \
  X(test_hpack_huffman_decoder)

uint32_t femu_crc32c_byte_sw(uint32_t crc, uint8_t b);
extern _Thread_local bool femu_crypto_force_scalar;

static uint64_t wct_random(uint64_t *state) {
  *state ^= *state << 13U;
  *state ^= *state >> 7U;
  *state ^= *state << 17U;
  return *state;
}

static uint32_t wct_crc_reference(uint32_t crc, const uint8_t *p, size_t n) {
  uint32_t state = ~crc;
  for (size_t i = 0U; i < n; i++) state = femu_crc32c_byte_sw(state, p[i]);
  return ~state;
}

static FEMU_TEST_NOINLINE void test_crc32c_tables_and_paths(void) {
#include "../native/crypto/femu_crc32c_shift.inc"
  for (unsigned b = 0U; b < 32U; b++) {
    uint32_t reg = 1U << b;
    for (unsigned i = 0U; i < 256U; i++) reg = femu_crc32c_byte_sw(reg, 0U);
    CHECK(reg == shift256[b]);
    for (unsigned i = 256U; i < 1024U; i++) reg = femu_crc32c_byte_sw(reg, 0U);
    CHECK(reg == shift1024[b]);
  }
  /* FemuCrc32cSlice.tables, the precondition of crc32c_sliced */
  for (uint32_t i = 0U; i < 256U; i++) {
    uint32_t reg = 0U;
    for (uint32_t k = 0U; k < 8U; k++) {
      reg = femu_crc32c_byte_sw(reg, k == 0U ? (uint8_t)i : 0U);
      CHECK(kCrc32cTables[256U * k + i] == reg);
    }
  }
  uint8_t *buf = (uint8_t *)malloc(65536U + 16U);
  CHECK(buf != NULL);
  uint64_t rng = 0x9E3779B97F4A7C15ULL;
  for (size_t i = 0U; i < 65536U + 16U; i++) buf[i] = (uint8_t)(wct_random(&rng) >> 32U);
  for (unsigned pass = 0U; pass < 2U; pass++) {
    femu_crypto_force_scalar = pass == 0U; /* the tables, then the CRC instruction where the build has one */
    CHECK(femu_crc32c(femu_slice_from_cstr("123456789")) == 0xE3069283U);
    CHECK(femu_crc32c_update(0x12345678U, buf, 0U) == 0x12345678U);
    CHECK(femu_crc32c_update(0x12345678U, NULL, 0U) == 0x12345678U);
    CHECK(femu_crc32c_update(0x12345678U, NULL, 9U) == 0x12345678U);
    for (size_t offset = 0U; offset < 9U; offset++) {
      for (size_t n = 0U; n <= 128U; n++) {
        uint32_t crc = (uint32_t)wct_random(&rng);
        CHECK(femu_crc32c_update(crc, buf + offset, n) == wct_crc_reference(crc, buf + offset, n));
      }
      static const size_t kLong[] = {0, 1, 7, 8, 15, 16, 63, 64, 191, 192, 255, 256, 767, 768, 769, 1000,
                                     1024, 1535, 1536, 3071, 3072, 3073, 3839, 3840, 3841, 4095, 4096, 6143, 6144, 65535, 65536};
      for (size_t i = 0U; i < sizeof(kLong) / sizeof(kLong[0]); i++) {
        size_t n = kLong[i], split = n / 3U;
        uint32_t seed = (uint32_t)wct_random(&rng) | 1U;
        uint32_t expected = wct_crc_reference(seed, buf + offset, n);
        CHECK(femu_crc32c_update(seed, buf + offset, n) == expected);
        uint32_t prefix = femu_crc32c_update(seed, buf + offset, split);
        CHECK(femu_crc32c_update(prefix, buf + offset + split, n - split) == expected);
        CHECK(femu_crc32c_update(0U, buf + offset, kLong[i]) == wct_crc_reference(0U, buf + offset, kLong[i]));
      }
    }
    /* In pieces it is the same as in one go */
    uint32_t whole = femu_crc32c(femu_slice_from_bytes(buf, 65536U)), pieces = 0U;
    for (size_t at = 0U; at < 65536U;) {
      size_t take = (size_t)(wct_random(&rng) % 100U);
      if (take > 65536U - at) take = 65536U - at;
      pieces = femu_crc32c_update(pieces, buf + at, take);
      at += take;
    }
    CHECK(pieces == whole);
    const size_t cuts[] = {767, 769, 3071, 3073};
    for (size_t j = 0; j < sizeof(cuts) / sizeof(*cuts); j++) {
      size_t cut = cuts[j];
      uint32_t prefix = femu_crc32c_update(0U, buf, cut);
      CHECK(femu_crc32c_update(prefix, buf + cut, 65536U - cut) == whole);
    }
  }
  femu_crypto_force_scalar = false;
  free(buf);
}

static FEMU_TEST_NOINLINE void test_ws_unmask_boundaries(void) {
  const uint8_t mask[] = {1, 7, 31, 255};
  const size_t sizes[] = {15, 16, 17, 31, 32, 33};
  for (size_t j = 0; j < sizeof(sizes) / sizeof(*sizes); j++) {
    size_t n = sizes[j];
    uint8_t *exact = malloc(n);
    CHECK(exact != NULL);
    memset(exact, 0x55, n);
    femu_ws_unmask(exact, n, mask);
    for (size_t i = 0; i < n; i++) CHECK(exact[i] == (0x55 ^ mask[i % 4]));
    free(exact);
  }
  uint64_t rng = 0x9E3779B97F4A7C15ULL;
  uint8_t *buf = malloc(65552U);
  CHECK(buf != NULL);
  uint8_t *ref = malloc(65552U);
  CHECK(ref != NULL);
  for (size_t k = 0; k <= 67; k++) {
    size_t n = k == 66 ? 4096 : k == 67 ? 65536 : k;
    size_t masks[] = {0, 2, 5, 6, 5 + n, 5 + n - 1};
    for (size_t j = 0; j < sizeof(masks) / sizeof(masks[0]); j++) {
      for (size_t i = 0; i < n + 10; i++) buf[i] = (uint8_t)wct_random(&rng);
      memcpy(ref, buf, n + 10);
      for (size_t i = 0; i < n; i++) ref[5 + i] ^= ref[masks[j] + i % 4];
      femu_ws_unmask(buf + 5, n, buf + masks[j]);
      CHECK(memcmp(ref, buf, n + 10) == 0);
    }
  }
  free(ref);
  free(buf);
}

static FEMU_TEST_NOINLINE void test_http_crlf_and_utf8_controls(void) {
  uint8_t *buf = malloc(2048U);
  CHECK(buf != NULL);
  for (size_t i = 0; i < 33; i++) {
    for (unsigned b = 0; b < 256; b++) {
      memset(buf, 'A', 64);
      buf[i] = (uint8_t)b;
      CHECK(femu_scalar_first_cr_or_lf16(buf) == ((i < 16 && (b == 10 || b == 13)) ? i : 16));
      CHECK(femu_scalar_any_ctl_or_non_ascii16(buf) == (i < 16 && (b < 32 || b >= 127)));
      CHECK(femu_simd_first_cr_or_lf16(buf) == ((i < 16 && (b == 10 || b == 13)) ? i : 16));
      CHECK(femu_simd_any_ctl_or_non_ascii16(buf) == (i < 16 && (b < 32 || b >= 127)));
      CHECK(femu_utf8_has_control_char(femu_slice_from_bytes(buf, 64)) == (b < 32 || b == 127));
      if (b >= 128 && b <= 191) {
        buf[i] = 0xC2;
        buf[i + 1] = (uint8_t)b;
        CHECK(femu_utf8_has_control_char(femu_slice_from_bytes(buf, 64)) == (b < 160));
      }
    }
  }
  static const char head[] = "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n";
  /* End the allocation at the last input byte so ASan sees a one-byte overread. */
  for (size_t len = 15; len <= 47; len += 16) {
    size_t total = sizeof(head) - 1 + len;
    uint8_t *exact = malloc(total);
    CHECK(exact != NULL);
    memcpy(exact, head, sizeof(head) - 1);
    uint8_t *line = exact + sizeof(head) - 1;
    memset(line, '0', len);
    CHECK(!femu_utf8_has_control_char(femu_slice_from_bytes(line, len)));
    femu_http1_req_t req;
    CHECK(femu_http1_parse_request_ex(femu_slice_from_bytes(exact, total), 4096, false, true, &req) ==
          FEMU_WIRE_NEED_MORE);
    free(exact);
  }
  memcpy(buf, head, sizeof(head) - 1);
  for (size_t n = 0; n <= 1100; n++) {
    if (n > 32 && n != 64 && n != 255 && n != 256 && n != 1100) continue;
    size_t end = sizeof(head) - 1 + n;
    memset(buf + sizeof(head) - 1, '0', n);
    const char *suffix[] = {"\n", "\rx", "\r", "\r\n\r\n"};
    for (size_t j = 0; j < 4; j++) {
      size_t count = strlen(suffix[j]);
      memcpy(buf + end, suffix[j], count);
      femu_http1_req_t req;
      femu_wire_err_t expected = FEMU_WIRE_ERR_BAD_REQUEST;
      if (n < 256 && j == 2) expected = FEMU_WIRE_NEED_MORE;
      if (n > 0 && n < 256 && j == 3) expected = FEMU_WIRE_OK;
      CHECK(femu_http1_parse_request_ex(femu_slice_from_bytes(buf, end + count), 4096, false, true, &req) == expected);
    }
  }
  free(buf);
}

/* --- R and R^2 mod n --- */

#define WCT_LIMBS (FEMU_RSA_MAX_BYTES / 8U)

/* a = 2a mod n by one shift, one comparison and one subtraction, for a < n. */
static void wct_double(uint64_t *a, const uint64_t *n, size_t k) {
  bool carry = false;
  for (size_t i = 0U; i < k; i++) {
    bool out = (a[i] >> 63U) != 0U;
    a[i] = (a[i] << 1U) | (carry ? 1U : 0U);
    carry = out;
  }
  bool above = true; /* a >= n */
  for (size_t i = k; !carry && i-- > 0U;) {
    if (a[i] != n[i]) {
      above = a[i] > n[i];
      break;
    }
  }
  if (!carry && !above) return;
  bool borrow = false;
  for (size_t i = 0U; i < k; i++) {
    uint64_t take = n[i] + (borrow ? 1U : 0U);
    bool next = take < n[i] || a[i] < take; /* n[i] + 1 wraps to zero: borrow on */
    a[i] -= take;
    borrow = next;
  }
}

static void wct_check_modulus(const uint64_t *n, size_t k) {
  uint64_t want[WCT_LIMBS] = {1U}, one[WCT_LIMBS], rr[WCT_LIMBS];
  femu_crypto_debug_rsa_mont(n, k, one, rr);
  for (size_t i = 0U; i < 64U * k; i++) wct_double(want, n, k);
  CHECK(memcmp(one, want, k * sizeof(uint64_t)) == 0);
  for (size_t i = 0U; i < 64U * k; i++) wct_double(want, n, k);
  CHECK(memcmp(rr, want, k * sizeof(uint64_t)) == 0);
}

static FEMU_TEST_NOINLINE void test_rsa_montgomery_constants(void) {
  /* The bit lengths of the supported keys, of the prime candidates, and around every limb boundary: a modulus may
   * leave high bits of its top limb unused, and an odd or composite limb count takes another chain of squarings. */
  static const struct { size_t bits, count; } kWidths[] = {
      {2U, 1U}, {3U, 4U}, {63U, 8U}, {64U, 8U}, {65U, 8U}, {128U, 8U}, {191U, 8U}, {1024U, 24U}, {2047U, 4U}, {2048U, 32U},
      {2049U, 4U}, {2056U, 4U}, {2112U, 4U}, {2113U, 4U}, {3071U, 4U}, {3072U, 24U}, {4032U, 3U}, {4095U, 3U}, {4096U, 16U},
      {6144U, 2U}, {8184U, 2U}, {8192U, 2U}};
  uint64_t rng = 0xD1B54A32D192ED03ULL, n[WCT_LIMBS];
  for (size_t w = 0U; w < sizeof(kWidths) / sizeof(kWidths[0]); w++) {
    size_t bits = kWidths[w].bits, k = (bits + 63U) / 64U, top = (bits - 1U) % 64U;
    for (size_t round = 0U; round < kWidths[w].count; round++) {
      for (size_t i = 0U; i < k; i++) n[i] = wct_random(&rng);
      n[k - 1U] = (n[k - 1U] & ((2ULL << top) - 1ULL)) | (1ULL << top);
      n[0] |= 1U;
      wct_check_modulus(n, k);
    }
  }
  static const size_t kLimbs[] = {1U, 2U, 3U, 16U, 32U, 33U, 48U, 64U};
  for (size_t w = 0U; w < sizeof(kLimbs) / sizeof(kLimbs[0]); w++) {
    size_t k = kLimbs[w];
    memset(n, 0xFF, sizeof(n)); /* 2^(64k) - 1 */
    wct_check_modulus(n, k);
    memset(n, 0, sizeof(n)); /* 2^(64k - 1) + 1, the least one that fills its limbs */
    n[k - 1U] = 1ULL << 63U;
    n[0] |= 1U;
    wct_check_modulus(n, k);
    memset(n, 0, sizeof(n)); /* zero high limbs */
    n[0] = 1000003U;
    wct_check_modulus(n, k);
  }
}

/* --- HPACK Huffman --- */

/* The `s` first of the `l` bits of `code`. */
static uint32_t wct_top(uint32_t code, uint32_t l, uint32_t s) { return code >> (l - s); }

static FEMU_TEST_NOINLINE void test_hpack_huffman_index_tables(void) {
  /* The code is canonical (within a length the codes follow the symbols, and each length goes on from the last) and
   * complete, so the lengths alone determine it and it is free of prefixes. */
  uint64_t next = 0U;
  uint32_t longer = 0U;
  for (uint32_t l = 1U; l <= 30U; l++) {
    next <<= 1U;
    for (uint32_t k = 0U; k < 257U; k++) {
      if (kHpackHuff[k].nbits != l) continue;
      CHECK(kHpackHuff[k].code == next);
      next++;
      if (l > 8U) longer++;
    }
  }
  CHECK(next == 1ULL << 30U && longer == sizeof(kHpackHuffLong) / sizeof(kHpackHuffLong[0]));
  for (uint32_t k = 0U; k < 257U; k++) {
    CHECK(kHpackHuff[k].nbits >= 5U && kHpackHuff[k].nbits <= 30U);
    for (uint32_t j = 0U; j < 257U; j++) {
      CHECK(j == k || kHpackHuff[k].nbits > kHpackHuff[j].nbits ||
            wct_top(kHpackHuff[j].code, kHpackHuff[j].nbits, kHpackHuff[k].nbits) != kHpackHuff[k].code);
    }
  }
  /* HPACK_HUFF_SHORT_OK and HPACK_HUFF_LONG_OK, the preconditions of the decoder's kernels */
  for (uint32_t p = 0U; p < 256U; p++) {
    uint32_t found = 257U;
    for (uint32_t k = 0U; k < 257U; k++) {
      if (kHpackHuff[k].nbits <= 8U && wct_top(p, 8U, kHpackHuff[k].nbits) == kHpackHuff[k].code) found = k;
    }
    CHECK(kHpackHuffShort[p] == found);
  }
  for (uint32_t l = 0U; l < 31U; l++) {
    for (uint32_t j = 0U; j < kHpackHuffCount[l]; j++) {
      CHECK(kHpackHuffStart[l] + j < 183U && kHpackHuffLong[kHpackHuffStart[l] + j] < 257U);
      hpack_huff_sym_t sym = kHpackHuff[kHpackHuffLong[kHpackHuffStart[l] + j]];
      CHECK(sym.nbits == l && sym.code == kHpackHuffFirst[l] + j);
    }
  }
  for (uint32_t k = 0U; k < 257U; k++) {
    uint32_t l = kHpackHuff[k].nbits;
    if (l > 8U) CHECK(kHpackHuff[k].code >= kHpackHuffFirst[l] && kHpackHuff[k].code - kHpackHuffFirst[l] < kHpackHuffCount[l]);
  }
}

typedef struct {
  uint8_t bytes[4096];
  size_t bits;
} wct_bits_t;

static void wct_put(wct_bits_t *b, uint32_t code, uint32_t nbits) {
  while (nbits-- > 0U) {
    if (b->bits % 8U == 0U) b->bytes[b->bits / 8U] = 0U;
    b->bytes[b->bits / 8U] |= (uint8_t)(((code >> nbits) & 1U) << (7U - b->bits % 8U));
    b->bits++;
  }
}

static void wct_put_symbol(wct_bits_t *b, uint32_t sym) { wct_put(b, kHpackHuff[sym].code, kHpackHuff[sym].nbits); }

static void wct_pad(wct_bits_t *b) {
  while (b->bits % 8U != 0U) wct_put(b, 1U, 1U);
}

/* The code tree: child[node][bit] is another node, or 1000 + symbol. */
static uint16_t g_wct_child[512][2];

static void wct_build_tree(void) {
  uint16_t nodes = 1U;
  memset(g_wct_child, 0, sizeof(g_wct_child));
  for (uint32_t k = 0U; k < 257U; k++) {
    uint16_t node = 0U;
    for (uint32_t l = kHpackHuff[k].nbits; l-- > 1U;) {
      uint16_t *child = &g_wct_child[node][(kHpackHuff[k].code >> l) & 1U];
      if (*child == 0U) *child = nodes++;
      node = *child;
    }
    g_wct_child[node][kHpackHuff[k].code & 1U] = (uint16_t)(1000U + k);
  }
  CHECK(nodes == 256U);
}

/* RFC 7541 section 5.2, one bit at a time: false for EOS, for more than seven bits of padding and for padding that is
 * not all ones. */
static bool wct_reference(const uint8_t *p, size_t n, uint8_t *out, size_t *out_len) {
  uint16_t node = 0U;
  size_t depth = 0U, len = 0U;
  bool ones = true;
  for (size_t i = 0U; i < 8U * n; i++) {
    unsigned bit = (p[i / 8U] >> (7U - i % 8U)) & 1U;
    uint16_t to = g_wct_child[node][bit];
    depth++;
    ones = ones && bit == 1U;
    node = to;
    if (to >= 1000U) {
      if (to == 1256U) return false;
      out[len++] = (uint8_t)(to - 1000U);
      node = 0U;
      depth = 0U;
      ones = true;
    }
  }
  *out_len = len;
  return depth <= 7U && ones;
}

typedef struct {
  const uint8_t *want;
  size_t want_len;
  unsigned calls;
} wct_field_t;

static bool wct_field(void *ctx, femu_slice_t name, femu_slice_t value) {
  wct_field_t *f = (wct_field_t *)ctx;
  f->calls++;
  CHECK(name.len == 1U && name.ptr[0] == 'x');
  CHECK(value.len == f->want_len && memcmp(value.ptr, f->want, f->want_len) == 0);
  return true;
}

/* Decode `n` bytes as the value of one literal field, and compare with the reference. Returns whether they are valid. */
static bool wct_compare(femu_arena_t *arena, const uint8_t *p, size_t n) {
  static uint8_t want[8192], block[4200];
  static femu_hpack_table_t table;
  wct_field_t field = {want, 0U, 0U};
  bool valid = wct_reference(p, n, want, &field.want_len);
  size_t at = 0U;
  block[at++] = 0x00U; /* a literal without indexing with a new name */
  block[at++] = 1U;
  block[at++] = 'x';
  if (n < 127U) {
    block[at++] = (uint8_t)(0x80U | n);
  } else {
    block[at++] = 0xFFU;
    size_t rest = n - 127U;
    for (; rest >= 128U; rest >>= 7U) block[at++] = (uint8_t)(0x80U | (rest & 0x7FU));
    block[at++] = (uint8_t)rest;
  }
  memcpy(block + at, p, n);
  femu_hpack_table_init(&table, 4096U);
  bool rejected = false;
  femu_wire_err_t err = femu_hpack_decode_fields(femu_slice_from_bytes(block, at + n), &table, arena, false, wct_field,
                                                 &field, &rejected);
  femu_arena_reset_state(arena);
  CHECK(err == (valid ? FEMU_WIRE_OK : FEMU_WIRE_ERR_HPACK) && !rejected && field.calls == (valid ? 1U : 0U));
  return valid;
}

static FEMU_TEST_NOINLINE void test_hpack_huffman_decoder(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  wct_build_tree();
  static wct_bits_t b;
  uint64_t rng = 0xA0761D6478BD642FULL;

  CHECK(wct_compare(&arena, (const uint8_t *)"", 0U));
  for (uint32_t s = 0U; s < 256U; s++) {
    /* The symbol alone; its padding with each bit cleared in turn; with a whole byte of padding too many */
    b.bits = 0U;
    wct_put_symbol(&b, s);
    size_t code_bits = b.bits;
    wct_pad(&b);
    CHECK(wct_compare(&arena, b.bytes, b.bits / 8U));
    for (size_t i = code_bits; i < b.bits; i++) {
      b.bytes[i / 8U] ^= (uint8_t)(0x80U >> (i % 8U));
      (void)wct_compare(&arena, b.bytes, b.bits / 8U);
      b.bytes[i / 8U] ^= (uint8_t)(0x80U >> (i % 8U));
    }
    wct_put(&b, 0xFFU, 8U);
    CHECK(!wct_compare(&arena, b.bytes, b.bits / 8U));
    /* EOS after it */
    b.bits = 0U;
    wct_put_symbol(&b, s);
    wct_put_symbol(&b, 256U);
    wct_pad(&b);
    CHECK(!wct_compare(&arena, b.bytes, b.bits / 8U));
    wct_put_symbol(&b, 'a');
    wct_pad(&b);
    CHECK(!wct_compare(&arena, b.bytes, b.bits / 8U));
    /* Every pair, so that every code meets every bit offset */
    for (uint32_t t = 0U; t < 256U; t++) {
      b.bits = 0U;
      wct_put_symbol(&b, s);
      wct_put_symbol(&b, t);
      wct_pad(&b);
      CHECK(wct_compare(&arena, b.bytes, b.bits / 8U));
    }
  }
  /* Every string of one and two bytes */
  for (uint32_t v = 0U; v < 65536U; v++) {
    uint8_t raw[2] = {(uint8_t)(v >> 8U), (uint8_t)v};
    if (v < 256U) (void)wct_compare(&arena, raw + 1, 1U);
    (void)wct_compare(&arena, raw, 2U);
  }
  /* Random symbols, whole, cut short at every byte, and with one bit changed */
  for (uint32_t round = 0U; round < 3000U; round++) {
    size_t count = 1U + (size_t)(wct_random(&rng) % 40U);
    b.bits = 0U;
    for (size_t i = 0U; i < count; i++) {
      uint64_t r = wct_random(&rng) >> 16U;
      wct_put_symbol(&b, (r & 3U) == 0U ? (uint32_t)(r >> 2U) % 256U : 32U + (uint32_t)(r >> 2U) % 95U);
    }
    wct_pad(&b);
    size_t n = b.bits / 8U;
    CHECK(wct_compare(&arena, b.bytes, n));
    for (size_t cut = 0U; cut < n; cut++) (void)wct_compare(&arena, b.bytes, cut);
    size_t flip = (size_t)(wct_random(&rng) % b.bits);
    b.bytes[flip / 8U] ^= (uint8_t)(0x80U >> (flip % 8U));
    (void)wct_compare(&arena, b.bytes, n);
  }
  /* Random bytes, half of them mostly ones, where the long codes are */
  for (uint32_t round = 0U; round < 60000U; round++) {
    uint8_t raw[24];
    size_t n = 1U + (size_t)(wct_random(&rng) % sizeof(raw));
    for (size_t i = 0U; i < n; i++) {
      uint64_t r = wct_random(&rng) >> 8U;
      raw[i] = (uint8_t)((round & 1U) != 0U ? (r | (r >> 8U) | (r >> 16U)) : r);
    }
    (void)wct_compare(&arena, raw, n);
  }
  /* Bearer tokens of up to 2,000 characters */
  static const char kUrl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.";
  for (uint32_t round = 0U; round < 200U; round++) {
    size_t count = 1U + (size_t)(wct_random(&rng) % 2000U);
    b.bits = 0U;
    for (const char *p = "Bearer "; *p != '\0'; p++) wct_put_symbol(&b, (uint8_t)*p);
    for (size_t i = 0U; i < count; i++) wct_put_symbol(&b, (uint8_t)kUrl[(wct_random(&rng) >> 16U) % 65U]);
    wct_pad(&b);
    CHECK(wct_compare(&arena, b.bytes, b.bits / 8U));
  }
  femu_arena_destroy(&arena);
}
