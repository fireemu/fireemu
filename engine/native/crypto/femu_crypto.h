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
  _ensures(return == (((_specint)raw_len * 4 + 2) / 3 <= 18446744073709551615))
  _ensures(return ==> *out_len == ((_specint)raw_len * 4 + 2) / 3)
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
  _ensures(return == (enc_len % 4 != 1))
  _ensures(return ==> *out_len == (_specint)enc_len * 3 / 4)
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
  _ensures(return == ((x >> n) | (x << (32U - n))))
{
  return (x >> n) | (x << (32U - n));
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
uint64_t femu_sha256_hw_block_count(void);
#endif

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
/* Emulator task dialect: the standard alphabet, with ASCII whitespace and '=' ignored. */
femu_crypto_err_t femu_base64_std_decode_task_body(femu_slice_t b64, femu_arena_t *arena, femu_slice_t *out_raw);

/* FIPS 180-4 SHA-256 (cumulative message length <= `FEMU_SHA256_MAX_INPUT_BYTES`, i.e., < 2^61 B)
 * & RFC 2104 HMAC-SHA256 (`key.len <= FEMU_SHA256_MAX_INPUT_BYTES` and `message.len <=
 * FEMU_SHA256_MAX_INPUT_BYTES - 64`). `femu_sha256_final_ok` and `femu_hmac_sha256_ok` return
 * `false` (and `femu_hmac_sha256_verify` fails closed) if any SHA-256 length limit overflows. */
void femu_sha256_init(femu_sha256_ctx_t *ctx);
void femu_sha256_update(femu_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
bool femu_sha256_final_ok(femu_sha256_ctx_t *ctx, uint8_t out_digest[FEMU_SHA256_DIGEST_BYTES]);
void femu_sha256_final(femu_sha256_ctx_t *ctx, uint8_t out_digest[FEMU_SHA256_DIGEST_BYTES]);
/* SAML XMLDSig supports 160, 256, 384 and 512 bits. Supply bits / 8 bytes for the digest. */
void femu_saml_hash(femu_slice_t message, unsigned bits, uint8_t *digest);
bool femu_saml_cert_ok(femu_slice_t pem);
bool femu_saml_rsa(femu_slice_t pem, femu_slice_t message, femu_slice_t signature, unsigned bits);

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
typedef struct {
  uint32_t state[4];
  uint64_t len;
  uint8_t block[64];
} femu_md5_ctx_t;

void femu_md5_init(femu_md5_ctx_t *ctx);
void femu_md5_update(femu_md5_ctx_t *ctx, const uint8_t *data, size_t len);
void femu_md5_final(femu_md5_ctx_t *ctx, uint8_t out_digest[FEMU_MD5_DIGEST_BYTES]);
void femu_md5(femu_slice_t data, uint8_t out_digest[FEMU_MD5_DIGEST_BYTES]);

/* --- The TOTP second factor: SHA-1, HMAC-SHA1, HOTP and base32 ---
 * FIPS 180-4 SHA-1 and RFC 2104 HMAC-SHA1 exist for RFC 4226 HOTP / RFC 6238 TOTP, whose authenticator
 * apps use HMAC-SHA1, and SHA-1 also for the node hashes of the Realtime Database (native/rtdb/femu_rtdb_hash.c),
 * which the SDKs and the official emulator define with it and which only detect a changed value; nothing may
 * rely on SHA-1's collision resistance. A `NULL` slice is the empty
 * input. `femu_hotp` truncates dynamically (RFC 4226 section 5.3) to `digits` (1 through 9) decimal digits.
 * Base32 is RFC 4648 section 6 (upper case, `=` padded); the decoder accepts upper case with optional
 * trailing padding and fails on anything else or when the result exceeds `cap`. */
#define FEMU_SHA1_DIGEST_BYTES 20U
void femu_sha1(femu_slice_t data, uint8_t out_digest[FEMU_SHA1_DIGEST_BYTES]);
void femu_hmac_sha1(femu_slice_t key, femu_slice_t msg, uint8_t out_mac[FEMU_SHA1_DIGEST_BYTES]);
uint32_t femu_hotp(femu_slice_t secret, uint64_t counter, unsigned digits);
femu_crypto_err_t femu_base32_encode(femu_slice_t raw, femu_arena_t *arena, femu_slice_t *out_b32);
bool femu_base32_decode(femu_slice_t b32, uint8_t *out, size_t cap, size_t *out_len);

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

/* Operating-system CSPRNG (`arc4random_buf` on the BSDs and macOS, `/dev/urandom` elsewhere). Returns `false`
 * when the source cannot be read; `out` then holds nothing a caller may use. */
bool femu_crypto_random_bytes(uint8_t *out, size_t len);
#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
/* Test builds only: the `nth` draw from now, and every later one, fails (`out` is zeroed); 0 switches it off. */
void femu_crypto_debug_fail_random(size_t nth);
/* Test builds only: how many draws were asked for since the process started (failed ones included). */
size_t femu_crypto_debug_random_draws(void);
/* Test builds only: R mod n and R^2 mod n for R = 2^(64k), as the RSA code prepares them for an odd `n` of `k` limbs
 * (little-endian, `k` from 1 to FEMU_RSA_MAX_BYTES / 8). */
void femu_crypto_debug_rsa_mont(const uint64_t *n, size_t k, uint64_t *one, uint64_t *rr);
#endif

/* RSA-2048 with the public exponent 65537 and RSASSA-PKCS1-v1_5 over SHA-256 (RFC 8017 sections 8.2 and 9.2),
 * the `RS256` of RFC 7518. Big-endian octet strings on the wire; `d` and the modulus are kept as
 * little-endian 64-bit limbs.
 * - The private exponentiation runs a fixed sequence of Montgomery operations per exponent bit and selects
 *   without branching, and a signature is checked with the public key before it is returned. This limits
 *   timing differences; it does not claim resistance to a local process-level side channel.
 * - `femu_rsa2048_generate` draws both primes from `femu_crypto_random_bytes` (Miller-Rabin with random
 *   bases) and wipes them; `femu_rsa2048_wipe` clears a key that is no longer needed. */
#define FEMU_RSA2048_BYTES 256U
#define FEMU_RSA2048_LIMBS 32U

typedef struct {
  uint64_t n[FEMU_RSA2048_LIMBS];
  uint64_t d[FEMU_RSA2048_LIMBS];
} femu_rsa2048_key_t;

/* Reproducible emulator keys only. Anyone knowing the seed can reproduce the private key. */
bool femu_rsa2048_generate_seeded(femu_rsa2048_key_t *out_key, uint64_t seed);
bool femu_rsa2048_generate(femu_rsa2048_key_t *out_key);
/* Like the synchronous generator, with cancellation between prime candidates when `cancel` is non-NULL. */
bool femu_rsa2048_generate_cancellable(femu_rsa2048_key_t *out_key, bool (*cancel)(const void *), const void *ctx);
void femu_rsa2048_wipe(femu_rsa2048_key_t *key);
void femu_rsa2048_public_modulus(const femu_rsa2048_key_t *key, uint8_t out_n_be[FEMU_RSA2048_BYTES]);

bool femu_rsa2048_sign_pkcs1_sha256(const femu_rsa2048_key_t *key,
                                    femu_slice_t message,
                                    uint8_t out_sig[FEMU_RSA2048_BYTES]);

/* Minimal unsigned big-endian public components. The modulus must be odd and 2048 to 8192 bits.
 * The exponent must be odd, at least three and strictly smaller than the modulus. */
#define FEMU_RSA_MAX_BYTES 1024U
bool femu_rsa_public_key_valid(femu_slice_t n, femu_slice_t e);
bool femu_rsa_verify_pkcs1_sha256(femu_slice_t n, femu_slice_t e, femu_slice_t message, femu_slice_t signature);

/* `true` only for a 256-byte signature below the modulus whose public operation yields exactly the
 * PKCS#1 v1.5 encoding of SHA-256(`message`). The modulus must be odd with its top bit set. */
bool femu_rsa2048_verify_pkcs1_sha256(const uint8_t n_be[FEMU_RSA2048_BYTES],
                                      femu_slice_t message,
                                      femu_slice_t signature);

#endif
