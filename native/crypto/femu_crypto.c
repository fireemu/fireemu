#include "femu_crypto.h"

#include <string.h>

#include "FemuCrypto.h"

#if !defined(FEMU_SCALAR_SCANS) && !defined(C2PULSE) && defined(__aarch64__) && \
    !defined(__AARCH64EB__) && defined(__ARM_FEATURE_CRC32)
#include <arm_acle.h>
#define FEMU_HW_CRC32C_ARM64 1
#endif

uint32_t femu_crc32c_byte_sw(uint32_t crc, uint8_t b)
{
  uint32_t c = crc ^ (uint32_t)b;
  uint32_t bit = 0U;
  while (bit < 8U)
    _invariant(bit <= 8U)
  {
    if ((c & 1U) != 0U) {
      c = (c >> 1U) ^ 2197175160U; /* 0x82F63B78U (Castagnoli reflected polynomial) */
    } else {
      c = c >> 1U;
    }
    bit = bit + 1U;
  }
  return c;
}

void femu_sha256_compress_block(_array uint32_t *state,
                                _array const uint8_t *block,
                                _array const uint32_t *k_tbl,
                                _array uint32_t *w)
  _requires(state._length == 8 && block._length == 64 && k_tbl._length == 64 && w._length == 64)
{
  uint32_t i = 0U;
  while (i < 16U)
    _invariant(i <= 16U && state._length == 8 && w._length == 64)
  {
    uint32_t off = i * 4U;
    uint32_t b0 = (uint32_t)block[off];
    uint32_t b1 = (uint32_t)block[off + 1U];
    uint32_t b2 = (uint32_t)block[off + 2U];
    uint32_t b3 = (uint32_t)block[off + 3U];
    w[i] = (b0 << 24U) | (b1 << 16U) | (b2 << 8U) | b3;
    i = i + 1U;
  }

  while (i < 64U)
    _invariant(i >= 16U && i <= 64U && state._length == 8 && w._length == 64)
  {
    uint32_t x15 = w[i - 15U];
    uint32_t x2  = w[i - 2U];
    uint32_t s0 = femu_sha256_rotr32(x15, 7U) ^ femu_sha256_rotr32(x15, 18U) ^ (x15 >> 3U);
    uint32_t s1 = femu_sha256_rotr32(x2, 17U) ^ femu_sha256_rotr32(x2, 19U) ^ (x2 >> 10U);
    /* Unsigned 32-bit modular addition (FIPS 180-4 §6.2.2) */
    w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    i = i + 1U;
  }

  uint32_t a = state[0U];
  uint32_t b = state[1U];
  uint32_t c = state[2U];
  uint32_t d = state[3U];
  uint32_t e = state[4U];
  uint32_t f = state[5U];
  uint32_t g = state[6U];
  uint32_t h = state[7U];

  uint32_t r = 0U;
  while (r < 64U)
    _invariant(r <= 64U && state._length == 8 && w._length == 64)
  {
    uint32_t S1 = femu_sha256_rotr32(e, 6U) ^ femu_sha256_rotr32(e, 11U) ^ femu_sha256_rotr32(e, 25U);
    uint32_t ch = (e & f) ^ ((~e) & g);
    uint32_t temp1 = h + S1 + ch + k_tbl[r] + w[r];
    uint32_t S0 = femu_sha256_rotr32(a, 2U) ^ femu_sha256_rotr32(a, 13U) ^ femu_sha256_rotr32(a, 22U);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t temp2 = S0 + maj;

    h = g;
    g = f;
    f = e;
    e = d + temp1;
    d = c;
    c = b;
    b = a;
    a = temp1 + temp2;
    r = r + 1U;
  }

  state[0U] = state[0U] + a;
  state[1U] = state[1U] + b;
  state[2U] = state[2U] + c;
  state[3U] = state[3U] + d;
  state[4U] = state[4U] + e;
  state[5U] = state[5U] + f;
  state[6U] = state[6U] + g;
  state[7U] = state[7U] + h;
}

#ifndef C2PULSE

static const uint32_t kSha256RoundConstants[64] = {
    0x428A2F98U, 0x71374491U, 0xB5C0FBCFU, 0xE9B5DBA5U,
    0x3956C25BU, 0x59F111F1U, 0x923F82A4U, 0xAB1C5ED5U,
    0xD807AA98U, 0x12835B01U, 0x243185BEU, 0x550C7DC3U,
    0x72BE5D74U, 0x80DEB1FEU, 0x9BDC06A7U, 0xC19BF174U,
    0xE49B69C1U, 0xEFBE4786U, 0x0FC19DC6U, 0x240CA1CCU,
    0x2DE92C6FU, 0x4A7484AAU, 0x5CB0A9DCU, 0x76F988DAU,
    0x983E5152U, 0xA831C66DU, 0xB00327C8U, 0xBF597FC7U,
    0xC6E00BF3U, 0xD5A79147U, 0x06CA6351U, 0x14292967U,
    0x27B70A85U, 0x2E1B2138U, 0x4D2C6DFCU, 0x53380D13U,
    0x650A7354U, 0x766A0ABBU, 0x81C2C92EU, 0x92722C85U,
    0xA2BFE8A1U, 0xA81A664BU, 0xC24B8B70U, 0xC76C51A3U,
    0xD192E819U, 0xD6990624U, 0xF40E3585U, 0x106AA070U,
    0x19A4C116U, 0x1E376C08U, 0x2748774CU, 0x34B0BCB5U,
    0x391C0CB3U, 0x4ED8AA4AU, 0x5B9CCA4FU, 0x682E6FF3U,
    0x748F82EEU, 0x78A5636FU, 0x84C87814U, 0x8CC70208U,
    0x90BEFFFAU, 0xA4506CEBU, 0xBEF9A3F7U, 0xC67178F2U
};

static void secure_zero_mem(void *p, size_t n) {
  volatile uint8_t *vp = (volatile uint8_t *)p;
  for (size_t i = 0U; i < n; i++) {
    vp[i] = 0U;
  }
}

bool femu_ct_slice_eq(femu_slice_t a, femu_slice_t b) {
  if (a.len != b.len) {
    return false;
  }
  if (a.len == 0U) {
    return true;
  }
  if (a.ptr == NULL || b.ptr == NULL) {
    return false;
  }
  size_t off = 0U;
  uint8_t diff_any = 0U;
  while (a.len - off > (size_t)UINT32_MAX) {
    bool chunk_eq = FemuCrypto_ct_memeq(
        (uint8_t *)(uintptr_t)(a.ptr + off),
        (uint8_t *)(uintptr_t)(b.ptr + off),
        UINT32_MAX);
    diff_any |= (uint8_t)(chunk_eq ? 0U : 1U);
    off += (size_t)UINT32_MAX;
  }
  bool tail_eq = FemuCrypto_ct_memeq(
      (uint8_t *)(uintptr_t)(a.ptr + off),
      (uint8_t *)(uintptr_t)(b.ptr + off),
      (uint32_t)(a.len - off));
  diff_any |= (uint8_t)(tail_eq ? 0U : 1U);
  return diff_any == 0U;
}

/* --- Base64url (unpadded RFC 7515) & Standard Base64 (padded RFC 4648) --- */

femu_crypto_err_t femu_base64url_encode(femu_slice_t raw,
                                        femu_arena_t *arena,
                                        femu_slice_t *out_b64) {
  if (arena == NULL || out_b64 == NULL || (raw.len > 0U && raw.ptr == NULL)) {
    return FEMU_CRYPTO_ERR_INVALID_INPUT;
  }
  uint64_t enc_u64 = 0ULL;
  if (!femu_b64url_encoded_len((uint64_t)raw.len, &enc_u64) || enc_u64 > (uint64_t)SIZE_MAX) {
    return FEMU_CRYPTO_ERR_OOM;
  }
  size_t enc_len = (size_t)enc_u64;
  if (enc_len == 0U) {
    *out_b64 = femu_slice_from_bytes((const uint8_t *)"", 0U);
    return FEMU_CRYPTO_OK;
  }
  uint8_t *dst = (uint8_t *)femu_arena_alloc_aligned(arena, enc_len, 1U);
  if (dst == NULL) {
    return FEMU_CRYPTO_ERR_OOM;
  }

  size_t i = 0U, o = 0U;
  while (raw.len - i >= 3U) {
    uint32_t bits = ((uint32_t)raw.ptr[i] << 16U) |
                    ((uint32_t)raw.ptr[i + 1U] << 8U) |
                    (uint32_t)raw.ptr[i + 2U];
    dst[o]      = FemuCrypto_b64url_encode_sextet((uint8_t)((bits >> 18U) & 0x3FU));
    dst[o + 1U] = FemuCrypto_b64url_encode_sextet((uint8_t)((bits >> 12U) & 0x3FU));
    dst[o + 2U] = FemuCrypto_b64url_encode_sextet((uint8_t)((bits >> 6U) & 0x3FU));
    dst[o + 3U] = FemuCrypto_b64url_encode_sextet((uint8_t)(bits & 0x3FU));
    i += 3U;
    o += 4U;
  }
  size_t rem = raw.len - i;
  if (rem == 1U) {
    uint32_t bits = (uint32_t)raw.ptr[i] << 16U;
    dst[o]      = FemuCrypto_b64url_encode_sextet((uint8_t)((bits >> 18U) & 0x3FU));
    dst[o + 1U] = FemuCrypto_b64url_encode_sextet((uint8_t)((bits >> 12U) & 0x3FU));
  } else if (rem == 2U) {
    uint32_t bits = ((uint32_t)raw.ptr[i] << 16U) | ((uint32_t)raw.ptr[i + 1U] << 8U);
    dst[o]      = FemuCrypto_b64url_encode_sextet((uint8_t)((bits >> 18U) & 0x3FU));
    dst[o + 1U] = FemuCrypto_b64url_encode_sextet((uint8_t)((bits >> 12U) & 0x3FU));
    dst[o + 2U] = FemuCrypto_b64url_encode_sextet((uint8_t)((bits >> 6U) & 0x3FU));
  }

  *out_b64 = femu_slice_from_bytes(dst, enc_len);
  return FEMU_CRYPTO_OK;
}

femu_crypto_err_t femu_base64url_decode_ex(femu_slice_t b64,
                                           bool reject_nonzero_trailing_bits,
                                           femu_arena_t *arena,
                                           femu_slice_t *out_raw) {
  if (arena == NULL || out_raw == NULL || (b64.len > 0U && b64.ptr == NULL)) {
    return FEMU_CRYPTO_ERR_INVALID_INPUT;
  }
  uint64_t dec_u64 = 0ULL;
  if (!femu_b64url_decoded_len((uint64_t)b64.len, &dec_u64)) {
    return FEMU_CRYPTO_ERR_INVALID_BASE64;
  }
  size_t dec_len = (size_t)dec_u64;
  if (dec_len == 0U) {
    *out_raw = femu_slice_from_bytes((const uint8_t *)"", 0U);
    return FEMU_CRYPTO_OK;
  }
  uint8_t *dst = (uint8_t *)femu_arena_alloc_aligned(arena, dec_len, 1U);
  if (dst == NULL) {
    return FEMU_CRYPTO_ERR_OOM;
  }

  size_t i = 0U, o = 0U;
  while (b64.len - i >= 4U) {
    uint8_t s0 = FemuCrypto_b64url_decode_byte(b64.ptr[i]);
    uint8_t s1 = FemuCrypto_b64url_decode_byte(b64.ptr[i + 1U]);
    uint8_t s2 = FemuCrypto_b64url_decode_byte(b64.ptr[i + 2U]);
    uint8_t s3 = FemuCrypto_b64url_decode_byte(b64.ptr[i + 3U]);
    if ((s0 | s1 | s2 | s3) >= 64U) {
      return FEMU_CRYPTO_ERR_INVALID_BASE64;
    }
    uint32_t bits = ((uint32_t)s0 << 18U) | ((uint32_t)s1 << 12U) |
                    ((uint32_t)s2 << 6U) | (uint32_t)s3;
    dst[o]      = (uint8_t)(bits >> 16U);
    dst[o + 1U] = (uint8_t)(bits >> 8U);
    dst[o + 2U] = (uint8_t)bits;
    i += 4U;
    o += 3U;
  }
  size_t rem = b64.len - i;
  if (rem == 2U) {
    uint8_t s0 = FemuCrypto_b64url_decode_byte(b64.ptr[i]);
    uint8_t s1 = FemuCrypto_b64url_decode_byte(b64.ptr[i + 1U]);
    if ((s0 | s1) >= 64U) {
      return FEMU_CRYPTO_ERR_INVALID_BASE64;
    }
    if (reject_nonzero_trailing_bits && (s1 & 0x0FU) != 0U) {
      return FEMU_CRYPTO_ERR_INVALID_BASE64;
    }
    dst[o] = (uint8_t)((s0 << 2U) | (s1 >> 4U));
  } else if (rem == 3U) {
    uint8_t s0 = FemuCrypto_b64url_decode_byte(b64.ptr[i]);
    uint8_t s1 = FemuCrypto_b64url_decode_byte(b64.ptr[i + 1U]);
    uint8_t s2 = FemuCrypto_b64url_decode_byte(b64.ptr[i + 2U]);
    if ((s0 | s1 | s2) >= 64U) {
      return FEMU_CRYPTO_ERR_INVALID_BASE64;
    }
    if (reject_nonzero_trailing_bits && (s2 & 0x03U) != 0U) {
      return FEMU_CRYPTO_ERR_INVALID_BASE64;
    }
    uint32_t bits = ((uint32_t)s0 << 12U) | ((uint32_t)s1 << 6U) | (uint32_t)s2;
    dst[o]      = (uint8_t)(bits >> 10U);
    dst[o + 1U] = (uint8_t)(bits >> 2U);
  }

  *out_raw = femu_slice_from_bytes(dst, dec_len);
  return FEMU_CRYPTO_OK;
}

femu_crypto_err_t femu_base64_std_encode(femu_slice_t raw,
                                         femu_arena_t *arena,
                                         femu_slice_t *out_b64) {
  if (arena == NULL || out_b64 == NULL || (raw.len > 0U && raw.ptr == NULL)) {
    return FEMU_CRYPTO_ERR_INVALID_INPUT;
  }
  if (raw.len == 0U) {
    *out_b64 = femu_slice_from_bytes((const uint8_t *)"", 0U);
    return FEMU_CRYPTO_OK;
  }
  if (raw.len > (SIZE_MAX / 4U) * 3U) {
    return FEMU_CRYPTO_ERR_OOM;
  }
  size_t groups = (raw.len / 3U) + ((raw.len % 3U) != 0U ? 1U : 0U);
  size_t enc_len = groups * 4U;
  uint8_t *dst = (uint8_t *)femu_arena_alloc_aligned(arena, enc_len, 1U);
  if (dst == NULL) {
    return FEMU_CRYPTO_ERR_OOM;
  }

  size_t i = 0U, o = 0U;
  while (raw.len - i >= 3U) {
    uint32_t bits = ((uint32_t)raw.ptr[i] << 16U) |
                    ((uint32_t)raw.ptr[i + 1U] << 8U) |
                    (uint32_t)raw.ptr[i + 2U];
    dst[o]      = FemuCrypto_b64std_encode_sextet((uint8_t)((bits >> 18U) & 0x3FU));
    dst[o + 1U] = FemuCrypto_b64std_encode_sextet((uint8_t)((bits >> 12U) & 0x3FU));
    dst[o + 2U] = FemuCrypto_b64std_encode_sextet((uint8_t)((bits >> 6U) & 0x3FU));
    dst[o + 3U] = FemuCrypto_b64std_encode_sextet((uint8_t)(bits & 0x3FU));
    i += 3U;
    o += 4U;
  }
  size_t rem = raw.len - i;
  if (rem == 1U) {
    uint32_t bits = (uint32_t)raw.ptr[i] << 16U;
    dst[o]      = FemuCrypto_b64std_encode_sextet((uint8_t)((bits >> 18U) & 0x3FU));
    dst[o + 1U] = FemuCrypto_b64std_encode_sextet((uint8_t)((bits >> 12U) & 0x3FU));
    dst[o + 2U] = '=';
    dst[o + 3U] = '=';
  } else if (rem == 2U) {
    uint32_t bits = ((uint32_t)raw.ptr[i] << 16U) | ((uint32_t)raw.ptr[i + 1U] << 8U);
    dst[o]      = FemuCrypto_b64std_encode_sextet((uint8_t)((bits >> 18U) & 0x3FU));
    dst[o + 1U] = FemuCrypto_b64std_encode_sextet((uint8_t)((bits >> 12U) & 0x3FU));
    dst[o + 2U] = FemuCrypto_b64std_encode_sextet((uint8_t)((bits >> 6U) & 0x3FU));
    dst[o + 3U] = '=';
  }

  *out_b64 = femu_slice_from_bytes(dst, enc_len);
  return FEMU_CRYPTO_OK;
}

femu_crypto_err_t femu_base64_std_decode(femu_slice_t b64,
                                         femu_arena_t *arena,
                                         femu_slice_t *out_raw) {
  if (arena == NULL || out_raw == NULL || (b64.len > 0U && b64.ptr == NULL)) {
    return FEMU_CRYPTO_ERR_INVALID_INPUT;
  }
  if (b64.len == 0U) {
    *out_raw = femu_slice_from_bytes((const uint8_t *)"", 0U);
    return FEMU_CRYPTO_OK;
  }
  if ((b64.len & 3U) != 0U) {
    return FEMU_CRYPTO_ERR_INVALID_BASE64;
  }
  size_t pad = 0U;
  if (b64.ptr[b64.len - 1U] == '=') {
    pad += 1U;
    if (b64.ptr[b64.len - 2U] == '=') {
      pad += 1U;
    }
  }
  size_t unpadded_len = b64.len - pad;
  size_t dec_len = (b64.len / 4U) * 3U - pad;
  if (dec_len == 0U) {
    return FEMU_CRYPTO_ERR_INVALID_BASE64;
  }
  uint8_t *dst = (uint8_t *)femu_arena_alloc_aligned(arena, dec_len, 1U);
  if (dst == NULL) {
    return FEMU_CRYPTO_ERR_OOM;
  }

  size_t full_limit = pad == 0U ? b64.len : (b64.len - 4U);
  size_t i = 0U, o = 0U;
  while (i < full_limit) {
    uint8_t s0 = FemuCrypto_b64std_decode_byte(b64.ptr[i]);
    uint8_t s1 = FemuCrypto_b64std_decode_byte(b64.ptr[i + 1U]);
    uint8_t s2 = FemuCrypto_b64std_decode_byte(b64.ptr[i + 2U]);
    uint8_t s3 = FemuCrypto_b64std_decode_byte(b64.ptr[i + 3U]);
    if ((s0 | s1 | s2 | s3) >= 64U) {
      return FEMU_CRYPTO_ERR_INVALID_BASE64;
    }
    uint32_t bits = ((uint32_t)s0 << 18U) | ((uint32_t)s1 << 12U) |
                    ((uint32_t)s2 << 6U) | (uint32_t)s3;
    dst[o]      = (uint8_t)(bits >> 16U);
    dst[o + 1U] = (uint8_t)(bits >> 8U);
    dst[o + 2U] = (uint8_t)bits;
    i += 4U;
    o += 3U;
  }

  if (pad == 2U) {
    uint8_t s0 = FemuCrypto_b64std_decode_byte(b64.ptr[i]);
    uint8_t s1 = FemuCrypto_b64std_decode_byte(b64.ptr[i + 1U]);
    if ((s0 | s1) >= 64U || (s1 & 0x0FU) != 0U || unpadded_len != i + 2U) {
      return FEMU_CRYPTO_ERR_INVALID_BASE64;
    }
    dst[o] = (uint8_t)((s0 << 2U) | (s1 >> 4U));
  } else if (pad == 1U) {
    uint8_t s0 = FemuCrypto_b64std_decode_byte(b64.ptr[i]);
    uint8_t s1 = FemuCrypto_b64std_decode_byte(b64.ptr[i + 1U]);
    uint8_t s2 = FemuCrypto_b64std_decode_byte(b64.ptr[i + 2U]);
    if ((s0 | s1 | s2) >= 64U || (s2 & 0x03U) != 0U || unpadded_len != i + 3U) {
      return FEMU_CRYPTO_ERR_INVALID_BASE64;
    }
    uint32_t bits = ((uint32_t)s0 << 12U) | ((uint32_t)s1 << 6U) | (uint32_t)s2;
    dst[o]      = (uint8_t)(bits >> 10U);
    dst[o + 1U] = (uint8_t)(bits >> 2U);
  }

  *out_raw = femu_slice_from_bytes(dst, dec_len);
  return FEMU_CRYPTO_OK;
}

/* --- FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256 --- */

void femu_sha256_init(femu_sha256_ctx_t *ctx) {
  if (ctx == NULL) return;
  memset(ctx, 0, sizeof(*ctx));
  ctx->state[0U] = 0x6A09E667U;
  ctx->state[1U] = 0xBB67AE85U;
  ctx->state[2U] = 0x3C6EF372U;
  ctx->state[3U] = 0xA54FF53AU;
  ctx->state[4U] = 0x510E527FU;
  ctx->state[5U] = 0x9B05688CU;
  ctx->state[6U] = 0x1F83D9ABU;
  ctx->state[7U] = 0x5BE0CD19U;
}

void femu_sha256_update(femu_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
  if (ctx == NULL || len == 0U || data == NULL) {
    return;
  }
  if ((uint64_t)len > FEMU_SHA256_MAX_INPUT_BYTES - ctx->total_bytes) {
    ctx->length_overflow = true;
  }
  ctx->total_bytes += (uint64_t)len;
  size_t pos = 0U;

  if (ctx->buf_used > 0U) {
    size_t space = FEMU_SHA256_BLOCK_BYTES - (size_t)ctx->buf_used;
    if (len < space) {
      memcpy(ctx->buf + ctx->buf_used, data, len);
      ctx->buf_used += (uint32_t)len;
      return;
    }
    memcpy(ctx->buf + ctx->buf_used, data, space);
    femu_sha256_compress_block(ctx->state, ctx->buf, kSha256RoundConstants, ctx->w_sched);
    ctx->buf_used = 0U;
    pos += space;
  }

  while (len - pos >= FEMU_SHA256_BLOCK_BYTES) {
    femu_sha256_compress_block(ctx->state, data + pos, kSha256RoundConstants, ctx->w_sched);
    pos += FEMU_SHA256_BLOCK_BYTES;
  }

  if (pos < len) {
    size_t rem = len - pos;
    memcpy(ctx->buf, data + pos, rem);
    ctx->buf_used = (uint32_t)rem;
  }
}

bool femu_sha256_final_ok(femu_sha256_ctx_t *ctx, uint8_t out_digest[FEMU_SHA256_DIGEST_BYTES]) {
  if (ctx == NULL || out_digest == NULL) {
    return false;
  }
  if (ctx->length_overflow) {
    memset(out_digest, 0, FEMU_SHA256_DIGEST_BYTES);
    secure_zero_mem(ctx, sizeof(*ctx));
    return false;
  }
  uint64_t total_bits = ctx->total_bytes * 8ULL;
  ctx->buf[ctx->buf_used++] = 0x80U;

  if (ctx->buf_used > 56U) {
    memset(ctx->buf + ctx->buf_used, 0, FEMU_SHA256_BLOCK_BYTES - (size_t)ctx->buf_used);
    femu_sha256_compress_block(ctx->state, ctx->buf, kSha256RoundConstants, ctx->w_sched);
    ctx->buf_used = 0U;
  }
  memset(ctx->buf + ctx->buf_used, 0, 56U - (size_t)ctx->buf_used);
  for (uint32_t i = 0U; i < 8U; i++) {
    ctx->buf[56U + i] = (uint8_t)(total_bits >> ((7U - i) * 8U));
  }
  femu_sha256_compress_block(ctx->state, ctx->buf, kSha256RoundConstants, ctx->w_sched);

  for (uint32_t i = 0U; i < 8U; i++) {
    uint32_t w = ctx->state[i];
    out_digest[i * 4U]      = (uint8_t)(w >> 24U);
    out_digest[i * 4U + 1U] = (uint8_t)(w >> 16U);
    out_digest[i * 4U + 2U] = (uint8_t)(w >> 8U);
    out_digest[i * 4U + 3U] = (uint8_t)w;
  }
  secure_zero_mem(ctx, sizeof(*ctx));
  return true;
}

void femu_sha256_final(femu_sha256_ctx_t *ctx, uint8_t out_digest[FEMU_SHA256_DIGEST_BYTES]) {
  (void)femu_sha256_final_ok(ctx, out_digest);
}

void femu_sha256(femu_slice_t data, uint8_t out_digest[FEMU_SHA256_DIGEST_BYTES]) {
  femu_sha256_ctx_t ctx;
  femu_sha256_init(&ctx);
  if (data.len > 0U && data.ptr != NULL) {
    femu_sha256_update(&ctx, data.ptr, data.len);
  }
  femu_sha256_final(&ctx, out_digest);
}

bool femu_hmac_sha256_ok(femu_slice_t key,
                         femu_slice_t message,
                         uint8_t out_mac[FEMU_SHA256_DIGEST_BYTES]) {
  if (out_mac == NULL) {
    return false;
  }
  if ((key.len > 0U && key.ptr == NULL) || (message.len > 0U && message.ptr == NULL)) {
    memset(out_mac, 0, FEMU_SHA256_DIGEST_BYTES);
    return false;
  }
  if ((uint64_t)key.len > FEMU_SHA256_MAX_INPUT_BYTES ||
      (uint64_t)message.len > FEMU_SHA256_MAX_INPUT_BYTES - FEMU_SHA256_BLOCK_BYTES) {
    memset(out_mac, 0, FEMU_SHA256_DIGEST_BYTES);
    return false;
  }

  uint8_t k_pad[FEMU_SHA256_BLOCK_BYTES];
  memset(k_pad, 0, sizeof(k_pad));
  femu_sha256_ctx_t ctx;
  if (key.len > FEMU_SHA256_BLOCK_BYTES) {
    femu_sha256_init(&ctx);
    femu_sha256_update(&ctx, key.ptr, key.len);
    if (!femu_sha256_final_ok(&ctx, k_pad)) {
      secure_zero_mem(k_pad, sizeof(k_pad));
      memset(out_mac, 0, FEMU_SHA256_DIGEST_BYTES);
      return false;
    }
  } else if (key.len > 0U) {
    memcpy(k_pad, key.ptr, key.len);
  }

  uint8_t ipad[FEMU_SHA256_BLOCK_BYTES];
  uint8_t opad[FEMU_SHA256_BLOCK_BYTES];
  for (uint32_t i = 0U; i < FEMU_SHA256_BLOCK_BYTES; i++) {
    ipad[i] = (uint8_t)(k_pad[i] ^ 0x36U);
    opad[i] = (uint8_t)(k_pad[i] ^ 0x5CU);
  }

  uint8_t inner_hash[FEMU_SHA256_DIGEST_BYTES];
  femu_sha256_init(&ctx);
  femu_sha256_update(&ctx, ipad, sizeof(ipad));
  if (message.len > 0U) {
    femu_sha256_update(&ctx, message.ptr, message.len);
  }
  bool ok_in = femu_sha256_final_ok(&ctx, inner_hash);

  bool ok_out = false;
  if (ok_in) {
    femu_sha256_init(&ctx);
    femu_sha256_update(&ctx, opad, sizeof(opad));
    femu_sha256_update(&ctx, inner_hash, sizeof(inner_hash));
    ok_out = femu_sha256_final_ok(&ctx, out_mac);
  } else {
    memset(out_mac, 0, FEMU_SHA256_DIGEST_BYTES);
  }

  secure_zero_mem(k_pad, sizeof(k_pad));
  secure_zero_mem(ipad, sizeof(ipad));
  secure_zero_mem(opad, sizeof(opad));
  secure_zero_mem(inner_hash, sizeof(inner_hash));
  return ok_out;
}

void femu_hmac_sha256(femu_slice_t key,
                      femu_slice_t message,
                      uint8_t out_mac[FEMU_SHA256_DIGEST_BYTES]) {
  (void)femu_hmac_sha256_ok(key, message, out_mac);
}

bool femu_hmac_sha256_verify(femu_slice_t key,
                             femu_slice_t message,
                             const uint8_t expected_mac[FEMU_SHA256_DIGEST_BYTES]) {
  if (expected_mac == NULL) {
    return false;
  }
  uint8_t actual[FEMU_SHA256_DIGEST_BYTES];
  if (!femu_hmac_sha256_ok(key, message, actual)) {
    secure_zero_mem(actual, sizeof(actual));
    return false;
  }
  bool ok = FemuCrypto_ct_memeq(actual, (uint8_t *)(uintptr_t)expected_mac, FEMU_SHA256_DIGEST_BYTES);
  secure_zero_mem(actual, sizeof(actual));
  return ok;
}

/* --- Castagnoli CRC32C (`0x82F63B78` reflected) --- */

uint32_t femu_crc32c_update(uint32_t crc, const uint8_t *data, size_t len) {
  if (len == 0U || data == NULL) {
    return crc;
  }
  uint32_t state = ~crc;
  size_t pos = 0U;
#if defined(FEMU_HW_CRC32C_ARM64)
  while (len - pos >= 8U) {
    uint64_t w64 = 0ULL;
    memcpy(&w64, data + pos, 8U);
    state = __crc32cd(state, w64);
    pos += 8U;
  }
  while (pos < len) {
    state = __crc32cb(state, data[pos++]);
  }
#else
  while (pos < len) {
    state = femu_crc32c_byte_sw(state, data[pos++]);
  }
#endif
  return ~state;
}

uint32_t femu_crc32c(femu_slice_t data) {
  return femu_crc32c_update(0U, data.ptr, data.len);
}

/* --- Zero-Copy Arena JWT (`HS256` & Emulator `"none"`) --- */

femu_crypto_err_t femu_jwt_encode_hs256(femu_slice_t payload_json,
                                        femu_slice_t secret,
                                        femu_arena_t *arena,
                                        femu_slice_t *out_token) {
  if (arena == NULL || out_token == NULL || (payload_json.len > 0U && payload_json.ptr == NULL) ||
      secret.ptr == NULL || secret.len < FEMU_JWT_HS256_MIN_SECRET_BYTES) {
    return FEMU_CRYPTO_ERR_INVALID_INPUT;
  }
  /* Fixed base64url("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" */
  static const char kHdrB64[] = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
  const size_t hdr_len = sizeof(kHdrB64) - 1U;

  femu_slice_t pay_b64;
  femu_crypto_err_t err = femu_base64url_encode(payload_json, arena, &pay_b64);
  if (err != FEMU_CRYPTO_OK) {
    return err;
  }

  /* Signing input: `<hdr>.<pay>` (`hdr_len + 1 + pay_b64.len`), followed by `.<sig_b64>` (43 chars) */
  if (pay_b64.len > SIZE_MAX - (hdr_len + 45U)) {
    return FEMU_CRYPTO_ERR_OOM;
  }
  size_t signing_len = hdr_len + 1U + pay_b64.len;
  size_t total_len = signing_len + 1U + 43U;
  uint8_t *tok = (uint8_t *)femu_arena_alloc_aligned(arena, total_len, 1U);
  if (tok == NULL) {
    return FEMU_CRYPTO_ERR_OOM;
  }
  memcpy(tok, kHdrB64, hdr_len);
  tok[hdr_len] = '.';
  if (pay_b64.len > 0U) {
    memcpy(tok + hdr_len + 1U, pay_b64.ptr, pay_b64.len);
  }

  uint8_t mac[FEMU_SHA256_DIGEST_BYTES];
  if (!femu_hmac_sha256_ok(secret, femu_slice_from_bytes(tok, signing_len), mac)) {
    secure_zero_mem(mac, sizeof(mac));
    return FEMU_CRYPTO_ERR_INVALID_INPUT;
  }
  femu_slice_t sig_b64;
  err = femu_base64url_encode(femu_slice_from_bytes(mac, sizeof(mac)), arena, &sig_b64);
  secure_zero_mem(mac, sizeof(mac));
  if (err != FEMU_CRYPTO_OK) {
    return err;
  }
  tok[signing_len] = '.';
  memcpy(tok + signing_len + 1U, sig_b64.ptr, sig_b64.len);
  *out_token = femu_slice_from_bytes(tok, signing_len + 1U + sig_b64.len);
  return FEMU_CRYPTO_OK;
}

femu_crypto_err_t femu_jwt_decode_and_verify(femu_slice_t token,
                                             femu_slice_t secret,
                                             bool allow_alg_none,
                                             femu_arena_t *arena,
                                             femu_jwt_verified_t *out_verified) {
  if (out_verified != NULL) {
    memset(out_verified, 0, sizeof(*out_verified));
  }
  if (arena == NULL || out_verified == NULL || token.ptr == NULL ||
      (secret.len > 0U && secret.ptr == NULL)) {
    return FEMU_CRYPTO_ERR_INVALID_INPUT;
  }

  /* Locate exact two '.' separators using `size_t` indices (32-bit `ptrdiff_t` safe) */
  size_t dot1 = SIZE_MAX, dot2 = SIZE_MAX;
  for (size_t i = 0U; i < token.len; i++) {
    if (token.ptr[i] == '.') {
      if (dot1 == SIZE_MAX) {
        dot1 = i;
      } else if (dot2 == SIZE_MAX) {
        dot2 = i;
      } else {
        return FEMU_CRYPTO_ERR_MALFORMED_JWT;
      }
    }
  }
  if (dot1 == SIZE_MAX || dot2 == SIZE_MAX || dot1 == 0U || dot2 == dot1 + 1U) {
    return FEMU_CRYPTO_ERR_MALFORMED_JWT;
  }

  femu_slice_t hdr_b64 = femu_slice_from_bytes(token.ptr, dot1);
  femu_slice_t pay_b64 = femu_slice_from_bytes(token.ptr + dot1 + 1U, dot2 - dot1 - 1U);
  femu_slice_t sig_b64 = femu_slice_from_bytes(token.ptr + dot2 + 1U, token.len - dot2 - 1U);

  femu_slice_t hdr_raw, pay_raw;
  femu_crypto_err_t berr = femu_base64url_decode(hdr_b64, arena, &hdr_raw);
  if (berr != FEMU_CRYPTO_OK) {
    return berr == FEMU_CRYPTO_ERR_OOM ? FEMU_CRYPTO_ERR_OOM : FEMU_CRYPTO_ERR_MALFORMED_JWT;
  }
  berr = femu_base64url_decode(pay_b64, arena, &pay_raw);
  if (berr != FEMU_CRYPTO_OK) {
    return berr == FEMU_CRYPTO_ERR_OOM ? FEMU_CRYPTO_ERR_OOM : FEMU_CRYPTO_ERR_MALFORMED_JWT;
  }

  femu_json_val_t hdr_obj, pay_obj;
  femu_json_err_t jerr = femu_json_parse(hdr_raw, arena, &hdr_obj);
  if (jerr != FEMU_JSON_OK) {
    return jerr == FEMU_JSON_ERR_OOM ? FEMU_CRYPTO_ERR_OOM : FEMU_CRYPTO_ERR_MALFORMED_JWT;
  }
  if (hdr_obj.kind != FEMU_JSON_OBJECT) {
    return FEMU_CRYPTO_ERR_MALFORMED_JWT;
  }
  jerr = femu_json_parse(pay_raw, arena, &pay_obj);
  if (jerr != FEMU_JSON_OK) {
    return jerr == FEMU_JSON_ERR_OOM ? FEMU_CRYPTO_ERR_OOM : FEMU_CRYPTO_ERR_MALFORMED_JWT;
  }
  if (pay_obj.kind != FEMU_JSON_OBJECT) {
    return FEMU_CRYPTO_ERR_MALFORMED_JWT;
  }

  /* RFC 7515 §4.1.11: reject malformed `"crit"` and fail closed on any unrecognized critical extension */
  const femu_json_val_t *crit_v = femu_json_object_get(&hdr_obj, femu_slice_from_cstr("crit"));
  if (crit_v != NULL) {
    if (crit_v->kind != FEMU_JSON_ARRAY || crit_v->u.array_val.count == 0U) {
      return FEMU_CRYPTO_ERR_MALFORMED_JWT;
    }
    for (size_t i = 0U; i < crit_v->u.array_val.count; i++) {
      const femu_json_val_t *item = &crit_v->u.array_val.items[i];
      if (item->kind != FEMU_JSON_STRING || item->u.str_val.len == 0U) {
        return FEMU_CRYPTO_ERR_MALFORMED_JWT;
      }
    }
    return FEMU_CRYPTO_ERR_UNSUPPORTED_ALG;
  }

  const femu_json_val_t *alg_v = femu_json_object_get(&hdr_obj, femu_slice_from_cstr("alg"));
  if (alg_v == NULL || alg_v->kind != FEMU_JSON_STRING) {
    return FEMU_CRYPTO_ERR_MALFORMED_JWT;
  }
  femu_slice_t alg = alg_v->u.str_val;

  if (femu_slice_eq(alg, femu_slice_from_cstr("HS256"))) {
    if (secret.ptr == NULL || secret.len < FEMU_JWT_HS256_MIN_SECRET_BYTES) {
      return FEMU_CRYPTO_ERR_INVALID_INPUT;
    }
    femu_slice_t sig_raw;
    berr = femu_base64url_decode(sig_b64, arena, &sig_raw);
    if (berr != FEMU_CRYPTO_OK) {
      return berr == FEMU_CRYPTO_ERR_OOM ? FEMU_CRYPTO_ERR_OOM : FEMU_CRYPTO_ERR_MALFORMED_JWT;
    }
    if (sig_raw.len != FEMU_SHA256_DIGEST_BYTES) {
      return FEMU_CRYPTO_ERR_SIGNATURE_MISMATCH;
    }
    femu_slice_t signing_input = femu_slice_from_bytes(token.ptr, dot2);
    if (!femu_hmac_sha256_verify(secret, signing_input, sig_raw.ptr)) {
      return FEMU_CRYPTO_ERR_SIGNATURE_MISMATCH;
    }
    out_verified->alg = alg;
    out_verified->header = hdr_obj;
    out_verified->payload = pay_obj;
    return FEMU_CRYPTO_OK;
  }

  if (femu_slice_eq(alg, femu_slice_from_cstr("none"))) {
    /* RFC 7519 §6.1 & `jwt.rs:89-95`: unsecured JWT is rejected unless `allow_alg_none` is true,
       AND MUST carry an empty signature segment (`header.payload.`). */
    if (!allow_alg_none) {
      return FEMU_CRYPTO_ERR_UNSUPPORTED_ALG;
    }
    if (sig_b64.len != 0U) {
      return FEMU_CRYPTO_ERR_MALFORMED_JWT;
    }
    out_verified->alg = alg;
    out_verified->header = hdr_obj;
    out_verified->payload = pay_obj;
    return FEMU_CRYPTO_OK;
  }

  return FEMU_CRYPTO_ERR_UNSUPPORTED_ALG;
}

#endif /* !C2PULSE */
