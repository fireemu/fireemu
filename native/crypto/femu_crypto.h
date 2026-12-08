#ifndef FEMU_CRYPTO_H
#define FEMU_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_json.h"
#include "femu_slice.h"
#include "pal.h"

#define FEMU_SHA256_BLOCK_BYTES         64U
#define FEMU_SHA256_DIGEST_BYTES        32U
#define FEMU_SHA256_MAX_INPUT_BYTES     ((1ULL << 61) - 1ULL) /* FIPS 180-4 §5.1.1 (< 2^64 bits) */
#define FEMU_JWT_HS256_MIN_SECRET_BYTES 32U                   /* RFC 7518 §3.2 (>= 256 bits) */

typedef enum {
  FEMU_CRYPTO_OK = 0,
  FEMU_CRYPTO_ERR_OOM,
  FEMU_CRYPTO_ERR_INVALID_INPUT,
  FEMU_CRYPTO_ERR_INVALID_BASE64,
  FEMU_CRYPTO_ERR_MALFORMED_JWT,
  FEMU_CRYPTO_ERR_UNSUPPORTED_ALG,
  FEMU_CRYPTO_ERR_SIGNATURE_MISMATCH
} femu_crypto_err_t;

typedef struct {
  uint32_t state[8];
  uint64_t total_bytes;
  uint32_t buf_used;
  bool length_overflow;
  uint8_t buf[FEMU_SHA256_BLOCK_BYTES];
  uint32_t w_sched[64];
} femu_sha256_ctx_t;

typedef struct {
  femu_slice_t alg;
  femu_json_val_t header;
  femu_json_val_t payload;
} femu_jwt_verified_t;

/* --- C-with-PAL verified Base64 length, SHA-256 block compression & CRC32C byte kernels --- */

static inline bool femu_b64url_encoded_len(uint64_t raw_len, _out uint64_t *out_len)
  _ensures(return ==> (raw_len == 0ULL ==> *out_len == 0ULL))
{
  if (raw_len > 13835058055282163711ULL) { /* Exact max raw_len whose unpadded len <= UINT64_MAX */
    *out_len = 0ULL;
    return false;
  }
  uint64_t full = raw_len / 3ULL;
  uint64_t rem = raw_len % 3ULL;
  uint64_t tail = rem == 0ULL ? 0ULL : (rem + 1ULL);
  *out_len = full * 4ULL + tail;
  return true;
}

static inline bool femu_b64url_decoded_len(uint64_t enc_len, _out uint64_t *out_len)
  _ensures(return ==> *out_len <= enc_len)
  _ensures((enc_len % 4ULL == 1ULL) ==> !return)
{
  uint64_t rem = enc_len % 4ULL;
  if (rem == 1ULL) {
    *out_len = 0ULL;
    return false;
  }
  uint64_t full = enc_len / 4ULL;
  uint64_t tail = rem == 0ULL ? 0ULL : (rem - 1ULL);
  *out_len = full * 3ULL + tail;
  return true;
}

static inline uint32_t femu_sha256_rotr32(uint32_t x, uint32_t n)
  _requires(n >= 1U && n <= 31U)
{
  return (x >> n) | (x << (32U - n));
}

void femu_sha256_compress_block(_array uint32_t *state,
                                _array const uint8_t *block,
                                _array const uint32_t *k_tbl,
                                _array uint32_t *w)
  _requires(state._length == 8 && block._length == 64 && k_tbl._length == 64 && w._length == 64);

uint32_t femu_crc32c_byte_sw(uint32_t crc, uint8_t b);

/* --- Public Constant-Time, Base64/Base64url, Digest, MAC, CRC32C & JWT API ---
 * Note: Arena-backed functions (`base64*`, `jwt*`) allocate into `arena`; if an error occurs
 * mid-operation, bump allocations remain owned by `arena` until rollback/reset/destroy. */

/* Constant-time equality over equal-length slices (delegates to Pulse-extracted `FemuCrypto_ct_memeq`) */
bool femu_ct_slice_eq(femu_slice_t a, femu_slice_t b);

/* Unpadded RFC 7515 Base64url (`reject_nonzero_trailing_bits = true` by default; `false` matches `jwt.rs`) */
femu_crypto_err_t femu_base64url_encode(femu_slice_t raw,
                                        femu_arena_t *arena,
                                        femu_slice_t *out_b64);

femu_crypto_err_t femu_base64url_decode_ex(femu_slice_t b64,
                                           bool reject_nonzero_trailing_bits,
                                           femu_arena_t *arena,
                                           femu_slice_t *out_raw);

static inline femu_crypto_err_t femu_base64url_decode(femu_slice_t b64,
                                                      femu_arena_t *arena,
                                                      femu_slice_t *out_raw) {
  return femu_base64url_decode_ex(b64, true, arena, out_raw);
}

/* Padded RFC 4648 Standard Base64 (`+`, `/`, `=`) */
femu_crypto_err_t femu_base64_std_encode(femu_slice_t raw,
                                         femu_arena_t *arena,
                                         femu_slice_t *out_b64);

femu_crypto_err_t femu_base64_std_decode(femu_slice_t b64,
                                         femu_arena_t *arena,
                                         femu_slice_t *out_raw);

/* FIPS 180-4 SHA-256 (cumulative message length <= `FEMU_SHA256_MAX_INPUT_BYTES`, i.e., < 2^61 B)
 * & RFC 2104 HMAC-SHA256 (`key.len <= FEMU_SHA256_MAX_INPUT_BYTES` and `message.len <=
 * FEMU_SHA256_MAX_INPUT_BYTES - 64`). `femu_sha256_final_ok` and `femu_hmac_sha256_ok` return
 * `false` (and `femu_hmac_sha256_verify` fails closed) if any SHA-256 length limit overflows. */
void femu_sha256_init(femu_sha256_ctx_t *ctx);
void femu_sha256_update(femu_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
bool femu_sha256_final_ok(femu_sha256_ctx_t *ctx, uint8_t out_digest[FEMU_SHA256_DIGEST_BYTES]);
void femu_sha256_final(femu_sha256_ctx_t *ctx, uint8_t out_digest[FEMU_SHA256_DIGEST_BYTES]);
void femu_sha256(femu_slice_t data, uint8_t out_digest[FEMU_SHA256_DIGEST_BYTES]);

bool femu_hmac_sha256_ok(femu_slice_t key,
                         femu_slice_t message,
                         uint8_t out_mac[FEMU_SHA256_DIGEST_BYTES]);

void femu_hmac_sha256(femu_slice_t key,
                      femu_slice_t message,
                      uint8_t out_mac[FEMU_SHA256_DIGEST_BYTES]);

bool femu_hmac_sha256_verify(femu_slice_t key,
                             femu_slice_t message,
                             const uint8_t expected_mac[FEMU_SHA256_DIGEST_BYTES]);

/* Castagnoli CRC32C (`0x82F63B78` reflected; ARM64 hardware CRC32C proved bit-exact in Z3) */
uint32_t femu_crc32c_update(uint32_t crc, const uint8_t *data, size_t len);
uint32_t femu_crc32c(femu_slice_t data);

/* IEEE 802.3 CRC-32 (`0xEDB88320` reflected) and RFC 1321 MD5, for the Security Rules
 * `hashing.crc32` / `hashing.md5`. Checksums only: neither is used where an attacker gains
 * from a collision. A `NULL` slice hashes as the empty input. */
#define FEMU_MD5_DIGEST_BYTES 16U
uint32_t femu_crc32_ieee(femu_slice_t data);
void femu_md5(femu_slice_t data, uint8_t out_digest[FEMU_MD5_DIGEST_BYTES]);

/* Compact JWS / JWT (`HS256` & optional emulator `"none"`):
 * - `HS256` requires `secret.len >= FEMU_JWT_HS256_MIN_SECRET_BYTES` (32 bytes, RFC 7518 §3.2).
 * - Rejects any JWS `"crit"` header extension (RFC 7515 §4.1.11) and algorithm confusion
 *   (`"RS256"` or non-empty signature on `"none"` is never accepted even when `allow_alg_none`).
 * - Verifies compact framing, JSON object header/payload, `alg`/`crit` policy, and cryptographic
 *   MAC. Temporal & principal claims (`exp`, `nbf`, `iat`, `iss`, `aud`, `sub`) are evaluated by
 *   the caller's Auth / Security Rules policy layer. `*out_verified` is zeroed on any failure. */
femu_crypto_err_t femu_jwt_encode_hs256(femu_slice_t payload_json,
                                        femu_slice_t secret,
                                        femu_arena_t *arena,
                                        femu_slice_t *out_token);

femu_crypto_err_t femu_jwt_decode_and_verify(femu_slice_t token,
                                             femu_slice_t secret,
                                             bool allow_alg_none,
                                             femu_arena_t *arena,
                                             femu_jwt_verified_t *out_verified);

#endif
