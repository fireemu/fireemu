#ifndef FEMU_PWHASH_H
#define FEMU_PWHASH_H

/* Verification of the password hashes `accounts:batchCreate` imports (the reference's
 * `identity_toolkit/password_hash.rs`): the fourteen algorithms production accepts, the parameter ranges it
 * validates at import, and the local work bounds that keep one sign-in from exhausting the process.
 *
 * Nothing here is a password store of this emulator's own: the functions exist to check a password against a
 * hash another system made. MD5, SHA-1 and unsalted digests are weak by design of those systems.
 *
 * Memory: scrypt and Argon2 take their work memory from `malloc` (at most FEMU_PWHASH_MAX_WORK_BYTES by the
 * bounds below) and wipe it before it is freed; a failed allocation is "cannot derive", never a match. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_json.h"
#include "femu_slice.h"

/* --- Primitives (exposed for the published test vectors) --- */

#define FEMU_SHA512_DIGEST_BYTES 64U
#define FEMU_PWHASH_MAX_DIGEST_BYTES 64U

typedef enum {
  FEMU_PWHASH_FAMILY_MD5 = 0,
  FEMU_PWHASH_FAMILY_SHA1,
  FEMU_PWHASH_FAMILY_SHA256,
  FEMU_PWHASH_FAMILY_SHA512
} femu_pwhash_family_t;

/* FIPS 180-4 SHA-512. A `NULL` slice is the empty input. */
void femu_sha512(femu_slice_t data, uint8_t out_digest[FEMU_SHA512_DIGEST_BYTES]);

/* The digest length of `family` in bytes (16, 20, 32 or 64). */
size_t femu_pwhash_digest_len(femu_pwhash_family_t family)
  _ensures(return == (family == 0 ? 16 : (family == 1 ? 20 : (family == 2 ? 32 : 64))));

/* RFC 2104 HMAC over `family`. `false` only when the scratch buffer for a long message cannot be allocated. */
bool femu_pwhash_hmac(femu_pwhash_family_t family, femu_slice_t key, femu_slice_t message,
                      uint8_t out_mac[FEMU_PWHASH_MAX_DIGEST_BYTES]);

/* RFC 8018 PBKDF2 with HMAC over `family`, `rounds` >= 1 iterations and `out_len` >= 1 output bytes. */
bool femu_pwhash_pbkdf2(femu_pwhash_family_t family, femu_slice_t password, femu_slice_t salt, uint32_t rounds,
                        uint8_t *out, size_t out_len);

/* RFC 7914 scrypt with N = 2^log_n. `false` for parameters outside the function's own domain (log_n >= 16 * r,
 * r = 0, p = 0, r * p >= 2^30, out_len = 0), for work memory above FEMU_PWHASH_MAX_WORK_BYTES, and when the memory
 * cannot be allocated. */
bool femu_pwhash_scrypt(femu_slice_t password, femu_slice_t salt, uint8_t log_n, uint32_t r, uint32_t p,
                        uint8_t *out, size_t out_len);

/* FIPS 197 AES-256 in counter mode (SP 800-38A) with a zero initial counter block, in place. */
void femu_pwhash_aes256_ctr_zero_iv(const uint8_t key[32], uint8_t *data, size_t len);

/* BLAKE2b (RFC 7693) without a key, `out_len` from 1 to 64. */
void femu_blake2b(femu_slice_t data, uint8_t *out, size_t out_len);

/* Whether `password` matches the modular-crypt bcrypt string `hash` (`$2a$`, `$2b$`, `$2x$` or `$2y$`, a cost from
 * 4 to 31, 22 characters of salt and 31 of hash). The password is NUL-terminated and cut to 72 bytes, as the
 * algorithm takes it. A malformed string matches nothing. */
bool femu_pwhash_bcrypt_verify(femu_slice_t password, femu_slice_t hash);

typedef enum { FEMU_ARGON2_D = 0, FEMU_ARGON2_I = 1, FEMU_ARGON2_ID = 2 } femu_argon2_variant_t;

/* RFC 9106 Argon2 (`version` 0x10 or 0x13). `false` for parameters outside the function's own domain (fewer than
 * 8 KiB per lane, a salt under 8 bytes, an output under 4 bytes, no pass, no lane), for more than
 * FEMU_PWHASH_MAX_WORK_BYTES of memory, and when the memory cannot be allocated. */
bool femu_pwhash_argon2(femu_argon2_variant_t variant, uint32_t version, uint32_t iterations, uint32_t memory_kib,
                        uint32_t parallelism, femu_slice_t password, femu_slice_t salt, femu_slice_t secret,
                        femu_slice_t associated_data, uint8_t *out, size_t out_len);

/* Standard or URL-safe base64, padded or not, as proto3 JSON reads `bytes` (`base64_decode`): any run of trailing
 * `=` is dropped, both alphabets are read, and only a length of 1 modulo 4 or a foreign character fails. */
bool femu_pwhash_base64_valid(femu_slice_t text);
/* The bytes of a text `femu_pwhash_base64_valid` accepts, in `arena`; `false` for another text and when the arena is
 * exhausted. */
bool femu_pwhash_base64_decode(femu_slice_t text, femu_arena_t *arena, femu_slice_t *out_raw);

/* --- The Hash Specification of One Import --- */

typedef enum {
  FEMU_PWHASH_MD5 = 1,
  FEMU_PWHASH_SHA,
  FEMU_PWHASH_HMAC,
  FEMU_PWHASH_PBKDF,
  FEMU_PWHASH_FIREBASE_SCRYPT,
  FEMU_PWHASH_STANDARD_SCRYPT,
  FEMU_PWHASH_BCRYPT,
  FEMU_PWHASH_ARGON2
} femu_pwhash_algorithm_t;

typedef struct {
  femu_pwhash_algorithm_t algorithm;
  femu_pwhash_family_t family; /* SHA, HMAC, PBKDF */
  bool salt_first;             /* SHA, HMAC: salt before password */
  uint32_t rounds;             /* MD5, SHA, PBKDF, Firebase scrypt */
  femu_slice_t key;            /* HMAC, Firebase scrypt: `signerKey` */
  femu_slice_t separator;      /* Firebase scrypt: `saltSeparator` */
  uint8_t memory_cost;         /* Firebase scrypt */
  uint8_t log_n;               /* standard scrypt */
  uint32_t block_size;
  uint32_t parallelization;
  uint32_t dk_len;
  femu_argon2_variant_t variant; /* Argon2 */
  uint32_t version;
  uint32_t iterations;
  uint32_t memory_kib;
  uint32_t parallelism;
  uint32_t hash_len;
  femu_slice_t associated_data;
} femu_pwhash_spec_t;

/* The ranges production validates at import, and the local bounds where production has none recorded
 * (`within_work_bounds`). */
#define FEMU_PWHASH_MAX_DIGEST_ROUNDS 8192U
#define FEMU_PWHASH_MAX_PBKDF_ROUNDS 120000U
#define FEMU_PWHASH_MAX_PBKDF_OUTPUT_BYTES 128U
#define FEMU_PWHASH_MAX_FIREBASE_SCRYPT_ROUNDS 8U
#define FEMU_PWHASH_MAX_FIREBASE_SCRYPT_MEMORY_COST 14U
#define FEMU_PWHASH_MAX_STANDARD_SCRYPT_MEMORY_BYTES (32ULL << 20)
#define FEMU_PWHASH_MAX_STANDARD_SCRYPT_PARALLELIZATION 16U
#define FEMU_PWHASH_MAX_STANDARD_SCRYPT_WORK_BYTES (128ULL << 20)
#define FEMU_PWHASH_MAX_STANDARD_SCRYPT_DK_LEN 1024U
#define FEMU_PWHASH_MAX_ARGON2_MEMORY_KIB 32768U
#define FEMU_PWHASH_MAX_ARGON2_ITERATIONS 16U
#define FEMU_PWHASH_MAX_ARGON2_PARALLELISM 16U
#define FEMU_PWHASH_MAX_ARGON2_HASH_LEN 1024U
#define FEMU_PWHASH_MAX_BCRYPT_COST 16U
/* The most work memory one derivation allocates: scrypt at N = 2 with 128 * r * N = 32 MiB and p = 4 holds V (32 MiB),
 * B (64 MiB) and two scratch chunks (32 MiB). verification/cbmc/verify_pwhash.c proves no admitted spec needs more. */
#define FEMU_PWHASH_MAX_WORK_BYTES (128ULL << 20)

/* The spec of a `batchCreate` request body (`spec_from_options`), whose `hashAlgorithm` the caller found present
 * and not null. On refusal returns the Identity Toolkit message (a static string) and leaves `*out` unspecified;
 * NULL when the spec holds. Byte members of `*out` live in `arena`; "" is returned when the arena is exhausted. */
const char *femu_pwhash_spec_from_options(const femu_json_val_t *options, femu_arena_t *arena, femu_pwhash_spec_t *out);

/* Whether deriving under `spec` for the stored `hash` stays within the bounds above. */
bool femu_pwhash_within_work_bounds(const femu_pwhash_spec_t *spec, femu_slice_t hash);

/* Whether `password` derives the imported `hash` under `spec` (`verify`). An empty hash never matches, a spec the
 * algorithm cannot run matches nothing, and the comparison is constant-time in the hash. The caller checks the
 * work bounds first. */
bool femu_pwhash_verify(const femu_pwhash_spec_t *spec, femu_slice_t password, femu_slice_t salt, femu_slice_t hash);

#endif
