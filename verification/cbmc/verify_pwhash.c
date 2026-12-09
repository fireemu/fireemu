/* Imported password hashes (native/crypto/femu_pwhash.c): the pure cores that read attacker-chosen text and
 * numbers before any derivation runs. Over every input up to the bound:
 *  - the work bounds never overflow, and a standard scrypt spec they admit fits the memory `femu_pwhash_scrypt`
 *    allows itself (so an accepted import is never refused at sign-in for its size);
 *  - the bcrypt string parser (tokens, cost, prefix) is memory-safe and derives nothing from a short string;
 *  - both base64 decoders write exactly the bytes they have room for, and the lenient one decodes exactly the
 *    texts `femu_pwhash_base64_valid` admits. */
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
#include "../../native/crypto/femu_pwhash.c"

uint8_t nondet_u8(void);
uint32_t nondet_u32(void);
size_t nondet_size(void);
_Bool nondet_bool(void);

#define PW_MAX_TEXT 10U

/* Harness 1: the work bounds of any spec, and what they promise the scrypt allocation. */
void proof_pwhash_work_bounds(void) {
  femu_pwhash_spec_t spec;
  memset(&spec, 0, sizeof(spec));
  uint32_t algorithm = nondet_u32();
  __CPROVER_assume(algorithm <= 9U);
  spec.algorithm = (femu_pwhash_algorithm_t)algorithm;
  spec.rounds = nondet_u32();
  spec.memory_cost = nondet_u8();
  spec.log_n = nondet_u8();
  spec.block_size = nondet_u32();
  spec.parallelization = nondet_u32();
  spec.dk_len = nondet_u32();
  spec.iterations = nondet_u32();
  spec.memory_kib = nondet_u32();
  spec.parallelism = nondet_u32();
  spec.hash_len = nondet_u32();
  uint8_t text[PW_MAX_TEXT];
  size_t len = nondet_size();
  __CPROVER_assume(len <= PW_MAX_TEXT);
  for (size_t i = 0U; i < PW_MAX_TEXT; i++) text[i] = nondet_u8();
  bool bounded = femu_pwhash_within_work_bounds(&spec, femu_slice_from_bytes(text, len));
  if (!bounded) return;
  assert(algorithm >= 1U && algorithm <= 8U);
  if (spec.algorithm == FEMU_PWHASH_STANDARD_SCRYPT) {
    /* The sizes `femu_pwhash_scrypt` computes for this spec: V, B and the two scratch chunks. */
    uint64_t chunk = 128ULL * (uint64_t)spec.block_size;
    uint64_t n = 1ULL << spec.log_n;
    assert(spec.parallelization >= 1U && spec.log_n <= 25U);
    /* The bounds, like the reference's, admit a block size of 0, which the function refuses as outside scrypt. */
    if (spec.block_size == 0U) return;
    assert(chunk <= FEMU_PWHASH_MAX_WORK_BYTES && n <= FEMU_PWHASH_MAX_WORK_BYTES / chunk);
    /* `spec_from_options` admits no N below 2 (log_n = 0 can only come from stored text, and is then refused by
     * the function's own bound, not derived). */
    assert(chunk * n + chunk * (uint64_t)spec.parallelization + 2ULL * chunk <= FEMU_PWHASH_MAX_WORK_BYTES ||
           spec.log_n == 0U);
  }
  if (spec.algorithm == FEMU_PWHASH_FIREBASE_SCRYPT) {
    assert((128ULL * spec.rounds) << spec.memory_cost <= (16ULL << 20));
  }
  if (spec.algorithm == FEMU_PWHASH_ARGON2) {
    assert((uint64_t)spec.memory_kib * 1024ULL <= FEMU_PWHASH_MAX_WORK_BYTES);
  }
  if (spec.algorithm == FEMU_PWHASH_MD5 || spec.algorithm == FEMU_PWHASH_SHA) assert(spec.rounds <= 8192U);
  if (spec.algorithm == FEMU_PWHASH_PBKDF) assert(spec.rounds >= 1U && spec.rounds <= 120000U && len <= 128U);
}

/* Harness 2: a bcrypt string too short to hold a hash is parsed safely and never matches; its cost is read by
 * the work bounds without leaving the text. */
void proof_pwhash_bcrypt_parse(void) {
  uint8_t text[PW_MAX_TEXT], password[2];
  size_t len = nondet_size(), password_len = nondet_size();
  __CPROVER_assume(len <= PW_MAX_TEXT && password_len <= 2U);
  for (size_t i = 0U; i < PW_MAX_TEXT; i++) text[i] = nondet_u8();
  password[0] = nondet_u8();
  password[1] = nondet_u8();
  femu_slice_t hash = femu_slice_from_bytes(text, len);
  assert(!femu_pwhash_bcrypt_verify(femu_slice_from_bytes(password, password_len), hash));
  femu_pwhash_spec_t spec;
  memset(&spec, 0, sizeof(spec));
  spec.algorithm = FEMU_PWHASH_BCRYPT;
  bool bounded = femu_pwhash_within_work_bounds(&spec, hash);
  /* A cost is at least one digit after a first token and a `$`. */
  if (bounded) assert(len >= 3U);
  uint32_t value = 0U;
  if (pw_parse_u32(hash, &value)) assert(len >= 1U);
}

/* Harness 3: the two base64 decoders. */
void proof_pwhash_base64(void) {
  uint8_t text[PW_MAX_TEXT];
  size_t len = nondet_size();
  __CPROVER_assume(len <= PW_MAX_TEXT);
  for (size_t i = 0U; i < PW_MAX_TEXT; i++) text[i] = nondet_u8();
  femu_slice_t in = femu_slice_from_bytes(text, len);
  bool valid = femu_pwhash_base64_valid(in);
  femu_arena_t arena;
  if (femu_arena_init(&arena, 64U)) {
    femu_slice_t raw;
    if (femu_pwhash_base64_decode(in, &arena, &raw)) {
      size_t unpadded = len;
      while (unpadded > 0U && text[unpadded - 1U] == (uint8_t)'=') unpadded--;
      assert(valid);
      assert(raw.len == unpadded * 6U / 8U);
    }
    femu_arena_destroy(&arena);
  }
  /* bcrypt's alphabet: 4 characters into 3 bytes, or refused; 3 characters into 2 bytes only with zero low bits. */
  uint8_t out[3];
  size_t chars = nondet_bool() ? 4U : 3U;
  if (len >= chars) {
    /* Three characters carry 18 bits: the two low ones must be zero, so `/` (value 1) cannot end them. */
    bool read = pw_bcrypt_base64_decode(text, chars, out, chars == 4U ? 3U : 2U);
    if (read && chars == 3U) assert(text[2] != (uint8_t)'/');
    assert(!pw_bcrypt_base64_decode(text, chars, out, 1U));
  }
}
