#define FEMU_SCALAR_SCANS 1
#define FEMU_ARENA_MIN_CHUNK_CAP 64ULL
#define FEMU_ARENA_MAX_TOTAL_BYTES 256ULL
#define FEMU_ARENA_MAX_CHECKPOINTS 2U

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#undef memcpy
#undef memmove
#undef memset

#include "../../native/base/femu_arena.c"
#include "../../native/base/femu_utf8.c"
#include "../../native/json/generated/FemuJsonEscape.c"
#include "../../native/json/femu_json.h"
#include "../../native/crypto/generated/FemuCrypto.c"
#include "../../native/crypto/femu_crypto.c"

uint8_t nondet_u8(void);
uint32_t nondet_u32(void);
uint64_t nondet_u64(void);

void proof_crypto_standard_alphabet(void) {
  uint8_t byte = nondet_u8();
  uint8_t sextet = byte & 63U;
  assert(b64std_alphabet[sextet] == FemuCrypto_b64std_encode_sextet(sextet));
  assert(b64std_inverse[byte] == FemuCrypto_b64std_decode_byte(byte));
  assert(b64url_alphabet[sextet] == FemuCrypto_b64url_encode_sextet(sextet));
  assert(b64url_inverse[byte] == FemuCrypto_b64url_decode_byte(byte));
}

void proof_json_decimal_append(void) {
  uint64_t accumulated = nondet_u64(), limit = nondet_u64();
  uint8_t digit = nondet_u8();
  __CPROVER_assume(digit <= 9U && digit <= limit);
  __uint128_t expected = (__uint128_t)accumulated * 10U + digit;
  uint64_t next;
  bool fits = femu_json_decimal_append(accumulated, limit, digit, &next);
  assert(fits == (expected <= limit));
  assert((__uint128_t)next == (fits ? expected : accumulated));
}

void proof_ct_slice_eq(void) {
  uint8_t x = nondet_u8(), y = nondet_u8();
  femu_slice_t a = {&x, nondet_u8() & 1U}, b = {&y, nondet_u8() & 1U};
  assert(femu_ct_slice_eq(a, b) == (a.len == b.len && (!a.len || x == y)));
  assert(!femu_ct_slice_eq(a, (femu_slice_t){NULL, 1U}));
}

/* Harness 1: Pulse `ct_memeq` exact equivalence + untrusted `Base64url` decoder roundtrips (`0..3` B) */
void proof_crypto_ct_and_b64url(void) {
  uint32_t clen = nondet_u32();
  __CPROVER_assume(clen <= 4U);
  uint8_t ca[4] = {nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8()};
  uint8_t cb[4] = {nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8()};
  bool ref_eq =
      (clen <= 0U || ca[0U] == cb[0U]) && (clen <= 1U || ca[1U] == cb[1U]) &&
      (clen <= 2U || ca[2U] == cb[2U]) && (clen <= 3U || ca[3U] == cb[3U]);
  assert(FemuCrypto_ct_memeq(ca, cb, clen) == ref_eq);

  femu_arena_t arena;
  if (!femu_arena_init(&arena, 64U)) {
    return;
  }
  /* Symbolic untrusted 0..4 byte Base64url input: `len == 1` MUST be rejected, and EVERY accepted
     canonical decode (`dec.len` in `0..3`) MUST roundtrip identically through `femu_base64url_encode`. */
  uint32_t blen = nondet_u32();
  __CPROVER_assume(blen <= 4U);
  uint8_t bbuf[4] = {nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8()};
  femu_slice_t in_b64 = femu_slice_from_bytes(bbuf, blen);
  femu_slice_t dec;
  femu_crypto_err_t derr = femu_base64url_decode(in_b64, &arena, &dec);
  if (blen == 0U) {
    assert(derr == FEMU_CRYPTO_OK && dec.len == 0U);
    femu_slice_t re0;
    assert(femu_base64url_encode(femu_slice_from_bytes(dec.ptr, 0U), &arena, &re0) ==
               FEMU_CRYPTO_OK &&
           re0.len == 0U);
  } else if (blen == 1U) {
    assert(derr == FEMU_CRYPTO_ERR_INVALID_BASE64);
  }
  if (derr == FEMU_CRYPTO_OK) {
    assert(dec.len <= 3U);
    femu_slice_t reenc;
    if (dec.len == 0U) {
      assert(blen == 0U);
      if (femu_base64url_encode(femu_slice_from_bytes(NULL, 0U), &arena, &reenc) == FEMU_CRYPTO_OK) {
        assert(reenc.len == 0U);
      }
    } else if (dec.len == 1U) {
      assert(blen == 2U);
      if (femu_base64url_encode(femu_slice_from_bytes(dec.ptr, 1U), &arena, &reenc) == FEMU_CRYPTO_OK) {
        assert(reenc.len == 2U && reenc.ptr[0U] == bbuf[0U] && reenc.ptr[1U] == bbuf[1U]);
      }
    } else if (dec.len == 2U) {
      assert(blen == 3U);
      if (femu_base64url_encode(femu_slice_from_bytes(dec.ptr, 2U), &arena, &reenc) == FEMU_CRYPTO_OK) {
        assert(reenc.len == 3U && reenc.ptr[0U] == bbuf[0U] && reenc.ptr[1U] == bbuf[1U] &&
               reenc.ptr[2U] == bbuf[2U]);
      }
    } else {
      assert(blen == 4U);
      if (femu_base64url_encode(femu_slice_from_bytes(dec.ptr, 3U), &arena, &reenc) == FEMU_CRYPTO_OK) {
        assert(reenc.len == 4U && reenc.ptr[0U] == bbuf[0U] && reenc.ptr[1U] == bbuf[1U] &&
               reenc.ptr[2U] == bbuf[2U] && reenc.ptr[3U] == bbuf[3U]);
      }
    }
  }
  femu_arena_destroy(&arena);
}

/* Harness 2: Pulse `FemuJsonEscape_json_decode_escape` bounds, surrogate safety, & UTF-8 shrinkage */
void proof_json_escape_bounds(void) {
  uint32_t elen = nondet_u32();
  __CPROVER_assume(elen <= 12U);
  uint8_t ebuf[12] = {
      nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8(),
      nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8(),
  };
  uint32_t cp = 0U, next_off = 0U;
  uint8_t st = FemuJsonEscape_json_decode_escape(ebuf, elen, 0U, elen, &cp, &next_off);
  if (st == 0U) {
    assert(next_off >= 1U && next_off <= elen);
    assert(cp <= 0x10FFFFU && (cp < 0xD800U || cp >= 0xE000U));
    assert(femu_json_utf8_scalar_len(cp) <= next_off + 1U);
  } else {
    assert(st >= 1U && st <= 4U);
    assert(cp == 0U && next_off == 0U);
  }
}

void proof_crypto_task_base64(void) {
  uint32_t len = nondet_u32();
  __CPROVER_assume(len <= 4U);
  uint8_t encoded[] = {nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8()};
  uint8_t digits[4] = {0};
  size_t count = 0U;
  bool valid = true;
  for (size_t i = 0U; i < len; i++) {
    uint8_t c = encoded[i];
    switch (c) {
      case '=': case ' ': case '\t': case '\n': case '\r': case '\f': continue;
      case '+': digits[count++] = 62U; continue;
      case '/': digits[count++] = 63U; continue;
      default: break;
    }
    if (c >= 'A' && c <= 'Z') digits[count++] = (uint8_t)(c - 'A');
    else if (c >= 'a' && c <= 'z') digits[count++] = (uint8_t)(c - 'a' + 26U);
    else if (c >= '0' && c <= '9') digits[count++] = (uint8_t)(c - '0' + 52U);
    else valid = false;
  }
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 64U)) return;
  femu_slice_t out;
  femu_crypto_err_t result = femu_base64_std_decode_task_body(femu_slice_from_bytes(encoded, len), &arena, &out);
  if (result != FEMU_CRYPTO_ERR_OOM) {
    assert(result == (valid ? FEMU_CRYPTO_OK : FEMU_CRYPTO_ERR_INVALID_BASE64));
    if (result == FEMU_CRYPTO_OK) {
      assert(out.len == (count * 6U) / 8U);
      if (out.len > 0U) assert(out.ptr[0] == (uint8_t)((digits[0] << 2U) | (digits[1] >> 4U)));
      if (out.len > 1U) assert(out.ptr[1] == (uint8_t)((digits[1] << 4U) | (digits[2] >> 2U)));
      if (out.len > 2U) assert(out.ptr[2] == (uint8_t)((digits[2] << 6U) | digits[3]));
    }
  }
  femu_arena_destroy(&arena);
}

/* Check public input bounds and zero extension across the first partial limb. */
void proof_rsa_public_inputs(void) {
  uint8_t bytes[FEMU_RSA_MAX_BYTES + 1U];
  size_t len = nondet_u32(), elen = nondet_u32();
  uint8_t exponent = nondet_u8();
  femu_slice_t n = femu_slice_from_bytes(bytes, len);
  uint8_t exp_bytes[FEMU_RSA_MAX_BYTES];
  exp_bytes[0] = exponent;
  if (femu_rsa_public_key_valid(n, femu_slice_from_bytes(exp_bytes, elen))) {
    assert(len >= 256U && len <= 1024U && elen >= 1U && elen <= len);
    assert((bytes[len - 1U] & 1U) != 0U && bytes[0] != 0U && (len > 256U || bytes[0] >= 128U));
    assert((exp_bytes[elen - 1U] & 1U) != 0U);
    assert(exponent != 0U && (elen > 1U || exponent >= 3U));
    size_t k = (len + 7U) / 8U;
    assert(k <= RSA_MAX_LIMBS && (len - 1U) / 8U < k && (elen - 1U) / 8U < k);
  }
  uint64_t limbs[2];
  rsa_import(limbs, 2U, femu_slice_from_bytes(bytes, 9U));
  assert(limbs[1] == bytes[0]);
  for (size_t i = 0U; i < 8U; i++) assert((uint8_t)(limbs[0] >> (8U * i)) == bytes[8U - i]);
}

void proof_blocking_seed_stream(void) {
  rsa_seed_stream_t stream;
  rsa_seed_init(&stream, nondet_u64());
  assert(stream.counter == 0);
  struct {
    uint8_t left, bytes[64], right;
  } block = {0};
  rsa_seed_block(&stream, block.bytes);
  assert(stream.counter == 1);
  assert(block.left == 0 && block.right == 0);
  secure_zero_mem(&stream, sizeof stream);
  for (unsigned i = 0; i < 8; ++i) assert(stream.key[i] == 0);
  assert(stream.counter == 0);
}
