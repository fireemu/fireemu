/* Conformance driver for the crypto and encoding primitives (native/crypto).
 *
 * Reads one request per line on stdin, `<op> <arg> ...`, where every argument is hex (`-` is empty) unless the op
 * says it is a decimal number, and prints one line per request: the result in hex, `true`/`false`, or `refused`
 * when the function rejects its arguments. test/conformance/compare_crypto.py feeds it the NIST CAVP, Wycheproof and
 * RFC vectors and random inputs it also gives to OpenSSL and Python.
 *
 *   sha1|sha256|sha512|md5 DATA            sha256s|md5s CHUNK(dec) DATA   (incremental, CHUNK bytes per update)
 *   blake2b OUTLEN(dec) DATA               hmac md5|sha1|sha256|sha512 KEY MSG     (femu_pwhash_hmac)
 *   hmacsha256 KEY MSG   hmacsha1 KEY MSG  hmacsha256v KEY MSG TAG               (femu_hmac_sha256_verify)
 *   pbkdf2 FAMILY PASSWORD SALT ROUNDS(dec) LEN(dec)
 *   scrypt PASSWORD SALT LOGN(dec) R(dec) P(dec) LEN(dec)
 *   argon2 d|i|id VERSION(dec) T(dec) M_KIB(dec) LANES(dec) PASSWORD SALT SECRET AD LEN(dec)
 *   aesctr KEY DATA   crc32 DATA   crc32c DATA
 *   b64url_enc|b64std_enc|b32enc DATA      b64url_dec|b64std_dec|b32dec TEXT
 *   hotp SECRET COUNTER(dec) DIGITS(dec)   bcrypt PASSWORD HASHTEXT
 *   rsaverify N E MSG SIG   rsasign N D MSG (2048-bit)   rsagen (prints `N D`) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_crypto.h"
#include "femu_pwhash.h"

#define MAX_ARGS 12

static int hexval(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* Decodes `text` in place; false when it is not hex. `-` is the empty string. */
static bool unhex(char *text, femu_slice_t *out) {
  size_t n = strlen(text);
  if (n == 1U && text[0] == '-') n = 0U;
  if (n % 2U != 0U) return false;
  uint8_t *p = (uint8_t *)text;
  for (size_t i = 0; i < n / 2U; i++) {
    int hi = hexval(text[2U * i]), lo = hexval(text[2U * i + 1U]);
    if (hi < 0 || lo < 0) return false;
    p[i] = (uint8_t)(hi * 16 + lo);
  }
  *out = femu_slice_from_bytes(p, n / 2U);
  return true;
}

static void put_hex(const uint8_t *p, size_t n) {
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
  if (n == 0U) putchar('-');
  putchar('\n');
}

static bool family(const char *s, femu_pwhash_family_t *out) {
  if (strcmp(s, "md5") == 0) *out = FEMU_PWHASH_FAMILY_MD5;
  else if (strcmp(s, "sha1") == 0) *out = FEMU_PWHASH_FAMILY_SHA1;
  else if (strcmp(s, "sha256") == 0) *out = FEMU_PWHASH_FAMILY_SHA256;
  else if (strcmp(s, "sha512") == 0) *out = FEMU_PWHASH_FAMILY_SHA512;
  else return false;
  return true;
}

/* A 2048-bit big-endian number (at most 256 bytes) as little-endian 64-bit limbs. */
static bool limbs_2048(femu_slice_t be, uint64_t limbs[FEMU_RSA2048_LIMBS]) {
  while (be.len > 0U && be.ptr[0] == 0U) {
    be.ptr++;
    be.len--;
  }
  if (be.len > FEMU_RSA2048_BYTES) return false;
  memset(limbs, 0, FEMU_RSA2048_LIMBS * sizeof(uint64_t));
  for (size_t i = 0; i < be.len; i++) {
    size_t bit = 8U * (be.len - 1U - i);
    limbs[bit / 64U] |= (uint64_t)be.ptr[i] << (bit % 64U);
  }
  return true;
}

static void put_limbs(const uint64_t limbs[FEMU_RSA2048_LIMBS]) {
  for (size_t i = FEMU_RSA2048_LIMBS; i-- > 0U;) printf("%016llx", (unsigned long long)limbs[i]);
}

static int run(char **argv, int argc, femu_arena_t *arena) {
  const char *op = argv[0];
  femu_slice_t a[MAX_ARGS];
  memset(a, 0, sizeof(a));
  static uint8_t out[1U << 20];
#define HEX(i) (unhex(argv[i], &a[i]))
#define NUM(i) (strtoull(argv[i], NULL, 10))
  if (strcmp(op, "sha1") == 0 || strcmp(op, "sha256") == 0 || strcmp(op, "sha512") == 0 || strcmp(op, "md5") == 0) {
    if (argc != 2 || !HEX(1)) return -1;
    if (op[3] == '1') femu_sha1(a[1], out), put_hex(out, 20U);
    else if (op[3] == '2') femu_sha256(a[1], out), put_hex(out, 32U);
    else if (op[3] == '5') femu_sha512(a[1], out), put_hex(out, 64U);
    else femu_md5(a[1], out), put_hex(out, 16U);
  } else if (strcmp(op, "sha256s") == 0 || strcmp(op, "md5s") == 0) {
    if (argc != 3 || !HEX(2)) return -1;
    size_t chunk = (size_t)NUM(1);
    if (chunk == 0U) return -1;
    if (op[0] == 's') {
      femu_sha256_ctx_t ctx;
      femu_sha256_init(&ctx);
      for (size_t i = 0; i < a[2].len; i += chunk) femu_sha256_update(&ctx, a[2].ptr + i, a[2].len - i < chunk ? a[2].len - i : chunk);
      femu_sha256_final(&ctx, out);
      put_hex(out, 32U);
    } else {
      femu_md5_ctx_t ctx;
      femu_md5_init(&ctx);
      for (size_t i = 0; i < a[2].len; i += chunk) femu_md5_update(&ctx, a[2].ptr + i, a[2].len - i < chunk ? a[2].len - i : chunk);
      femu_md5_final(&ctx, out);
      put_hex(out, 16U);
    }
  } else if (strcmp(op, "blake2b") == 0) {
    if (argc != 3 || !HEX(2)) return -1;
    size_t n = (size_t)NUM(1);
    if (n < 1U || n > 64U) return -1;
    femu_blake2b(a[2], out, n);
    put_hex(out, n);
  } else if (strcmp(op, "hmac") == 0) {
    femu_pwhash_family_t f;
    if (argc != 4 || !family(argv[1], &f) || !HEX(2) || !HEX(3)) return -1;
    if (!femu_pwhash_hmac(f, a[2], a[3], out)) return puts("refused"), 0;
    put_hex(out, femu_pwhash_digest_len(f));
  } else if (strcmp(op, "hmacsha256") == 0 || strcmp(op, "hmacsha1") == 0) {
    if (argc != 3 || !HEX(1) || !HEX(2)) return -1;
    if (op[7] == '2') femu_hmac_sha256(a[1], a[2], out), put_hex(out, 32U);
    else femu_hmac_sha1(a[1], a[2], out), put_hex(out, 20U);
  } else if (strcmp(op, "hmacsha256v") == 0) {
    if (argc != 4 || !HEX(1) || !HEX(2) || !HEX(3) || a[3].len != 32U) return -1;
    puts(femu_hmac_sha256_verify(a[1], a[2], a[3].ptr) ? "true" : "false");
  } else if (strcmp(op, "pbkdf2") == 0) {
    femu_pwhash_family_t f;
    if (argc != 6 || !family(argv[1], &f) || !HEX(2) || !HEX(3)) return -1;
    size_t n = (size_t)NUM(5);
    if (n > sizeof(out)) return -1;
    if (!femu_pwhash_pbkdf2(f, a[2], a[3], (uint32_t)NUM(4), out, n)) return puts("refused"), 0;
    put_hex(out, n);
  } else if (strcmp(op, "scrypt") == 0) {
    if (argc != 7 || !HEX(1) || !HEX(2)) return -1;
    size_t n = (size_t)NUM(6);
    if (n > sizeof(out)) return -1;
    if (!femu_pwhash_scrypt(a[1], a[2], (uint8_t)NUM(3), (uint32_t)NUM(4), (uint32_t)NUM(5), out, n)) {
      return puts("refused"), 0;
    }
    put_hex(out, n);
  } else if (strcmp(op, "argon2") == 0) {
    if (argc != 11 || !HEX(6) || !HEX(7) || !HEX(8) || !HEX(9)) return -1;
    femu_argon2_variant_t v;
    if (strcmp(argv[1], "d") == 0) v = FEMU_ARGON2_D;
    else if (strcmp(argv[1], "i") == 0) v = FEMU_ARGON2_I;
    else if (strcmp(argv[1], "id") == 0) v = FEMU_ARGON2_ID;
    else return -1;
    size_t n = (size_t)NUM(10);
    if (n > sizeof(out)) return -1;
    if (!femu_pwhash_argon2(v, (uint32_t)NUM(2), (uint32_t)NUM(3), (uint32_t)NUM(4), (uint32_t)NUM(5), a[6], a[7], a[8],
                            a[9], out, n)) {
      return puts("refused"), 0;
    }
    put_hex(out, n);
  } else if (strcmp(op, "aesctr") == 0) {
    if (argc != 3 || !HEX(1) || !HEX(2) || a[1].len != 32U || a[2].len > sizeof(out)) return -1;
    memcpy(out, a[2].ptr, a[2].len);
    femu_pwhash_aes256_ctr_zero_iv(a[1].ptr, out, a[2].len);
    put_hex(out, a[2].len);
  } else if (strcmp(op, "crc32") == 0 || strcmp(op, "crc32c") == 0) {
    if (argc != 2 || !HEX(1)) return -1;
    printf("%08x\n", op[5] == 'c' ? femu_crc32c(a[1]) : femu_crc32_ieee(a[1]));
  } else if (strcmp(op, "b64url_enc") == 0 || strcmp(op, "b64std_enc") == 0 || strcmp(op, "b32enc") == 0) {
    if (argc != 2 || !HEX(1)) return -1;
    femu_slice_t text;
    femu_crypto_err_t e = op[1] == '3' ? femu_base32_encode(a[1], arena, &text)
                          : op[3] == 'u' ? femu_base64url_encode(a[1], arena, &text)
                                         : femu_base64_std_encode(a[1], arena, &text);
    if (e != FEMU_CRYPTO_OK) return puts("refused"), 0;
    put_hex(text.ptr, text.len);
  } else if (strcmp(op, "b64url_dec") == 0 || strcmp(op, "b64std_dec") == 0) {
    if (argc != 2 || !HEX(1)) return -1;
    femu_slice_t raw;
    femu_crypto_err_t e = op[3] == 'u' ? femu_base64url_decode_ex(a[1], true, arena, &raw)
                                       : femu_base64_std_decode(a[1], arena, &raw);
    if (e != FEMU_CRYPTO_OK) return puts("refused"), 0;
    put_hex(raw.ptr, raw.len);
  } else if (strcmp(op, "b32dec") == 0) {
    if (argc != 2 || !HEX(1)) return -1;
    size_t n = 0U;
    if (!femu_base32_decode(a[1], out, sizeof(out), &n)) return puts("refused"), 0;
    put_hex(out, n);
  } else if (strcmp(op, "hotp") == 0) {
    if (argc != 4 || !HEX(1)) return -1;
    unsigned digits = (unsigned)NUM(3);
    printf("%0*u\n", (int)digits, femu_hotp(a[1], (uint64_t)NUM(2), digits));
  } else if (strcmp(op, "bcrypt") == 0) {
    if (argc != 3 || !HEX(1) || !HEX(2)) return -1;
    puts(femu_pwhash_bcrypt_verify(a[1], a[2]) ? "true" : "false");
  } else if (strcmp(op, "jwtenc") == 0) {
    /* jwtenc <payload> <secret>: an HS256 token, or err <code>. */
    if (argc != 3 || !HEX(1) || !HEX(2)) return -1;
    femu_slice_t token;
    femu_crypto_err_t e = femu_jwt_encode_hs256(a[1], a[2], arena, &token);
    if (e != FEMU_CRYPTO_OK) return printf("err %d\n", (int)e), 0;
    put_hex(token.ptr, token.len);
  } else if (strcmp(op, "jwtenc_cap") == 0) {
    /* jwtenc_cap <cap_bytes> <payload> <secret>: same as jwtenc under a bounded arena cap. */
    if (argc != 4 || !HEX(2) || !HEX(3)) return -1;
    size_t cap = (size_t)NUM(1);
    femu_arena_t bounded;
    if (!femu_arena_init_bounded(&bounded, cap, cap)) return printf("err %d\n", (int)FEMU_CRYPTO_ERR_OOM), 0;
    femu_slice_t token;
    femu_crypto_err_t e = femu_jwt_encode_hs256(a[2], a[3], &bounded, &token);
    if (e != FEMU_CRYPTO_OK) {
      printf("err %d\n", (int)e);
    } else {
      put_hex(token.ptr, token.len);
    }
    femu_arena_destroy(&bounded);
  } else if (strcmp(op, "jwtdec") == 0) {
    /* jwtdec <token> <secret> <allow none 0|1>: ok <alg> <decoded payload bytes>, or err <code>. */
    if (argc != 4 || !HEX(1) || !HEX(2)) return -1;
    femu_jwt_verified_t v;
    femu_crypto_err_t e = femu_jwt_decode_and_verify(a[1], a[2], NUM(3) != 0U, arena, &v);
    if (e != FEMU_CRYPTO_OK) return printf("err %d\n", (int)e), 0;
    const uint8_t *dot1 = memchr(a[1].ptr, '.', a[1].len);
    const uint8_t *dot2 = memchr(dot1 + 1, '.', a[1].len - (size_t)(dot1 + 1 - a[1].ptr));
    femu_slice_t raw;
    if (femu_base64url_decode_ex(femu_slice_from_bytes(dot1 + 1, (size_t)(dot2 - dot1 - 1)), false, arena, &raw) != FEMU_CRYPTO_OK) {
      return puts("err payload"), 0;
    }
    printf("ok %.*s ", (int)v.alg.len, (const char *)v.alg.ptr);
    put_hex(raw.ptr, raw.len);
  } else if (strcmp(op, "jwtdec_cap") == 0) {
    /* jwtdec_cap <cap_bytes> <token> <secret> <allow none 0|1>: same as jwtdec under a bounded arena cap. */
    if (argc != 5 || !HEX(2) || !HEX(3)) return -1;
    size_t cap = (size_t)NUM(1);
    femu_arena_t bounded;
    if (!femu_arena_init_bounded(&bounded, cap, cap)) return printf("err %d\n", (int)FEMU_CRYPTO_ERR_OOM), 0;
    femu_jwt_verified_t v;
    femu_crypto_err_t e = femu_jwt_decode_and_verify(a[2], a[3], NUM(4) != 0U, &bounded, &v);
    if (e != FEMU_CRYPTO_OK) {
      printf("err %d\n", (int)e);
    } else {
      printf("ok %.*s\n", (int)v.alg.len, (const char *)v.alg.ptr);
    }
    femu_arena_destroy(&bounded);
  } else if (strcmp(op, "rsakey") == 0) {
    /* rsakey <n_hex> <e_hex>: checks femu_rsa_public_key_valid. */
    if (argc != 3 || !HEX(1) || !HEX(2)) return -1;
    puts(femu_rsa_public_key_valid(a[1], a[2]) ? "ok" : "refused");
  } else if (strcmp(op, "pwhash_bounds") == 0) {
    /* pwhash_bounds <json_options_hex> <hash_hex>: checks import spec validation and product work bounds. */
    if (argc != 3 || !HEX(1) || !HEX(2)) return -1;
    femu_json_val_t opts;
    if (femu_json_parse(a[1], arena, &opts) != FEMU_JSON_OK || opts.kind != FEMU_JSON_OBJECT) {
      return puts("bad-json"), 0;
    }
    femu_pwhash_spec_t spec;
    memset(&spec, 0, sizeof(spec));
    const char *err = femu_pwhash_spec_from_options(&opts, arena, &spec);
    if (err != NULL) {
      printf("spec_err %s\n", err);
    } else if (!femu_pwhash_within_work_bounds(&spec, a[2])) {
      puts("bounds_refused");
    } else {
      puts("ok");
    }
  } else if (strcmp(op, "rsaverify") == 0) {
    if (argc != 5 || !HEX(1) || !HEX(2) || !HEX(3) || !HEX(4)) return -1;
    if (!femu_rsa_public_key_valid(a[1], a[2])) return puts("refused"), 0;
    puts(femu_rsa_verify_pkcs1_sha256(a[1], a[2], a[3], a[4]) ? "true" : "false");
  } else if (strcmp(op, "rsasign") == 0) {
    if (argc != 4 || !HEX(1) || !HEX(2) || !HEX(3)) return -1;
    femu_rsa2048_key_t key;
    if (!limbs_2048(a[1], key.n) || !limbs_2048(a[2], key.d)) return -1;
    if (!femu_rsa2048_sign_pkcs1_sha256(&key, a[3], out)) return puts("refused"), 0;
    put_hex(out, FEMU_RSA2048_BYTES);
  } else if (strcmp(op, "rsagen") == 0) {
    femu_rsa2048_key_t key;
    if (!femu_rsa2048_generate(&key)) return puts("refused"), 0;
    put_limbs(key.n);
    putchar(' ');
    put_limbs(key.d);
    putchar('\n');
    femu_rsa2048_wipe(&key);
  } else {
    return -1;
  }
#undef HEX
#undef NUM
  return 0;
}

int main(void) {
  static char line[1U << 22];
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 1U << 16)) return 1;
  while (fgets(line, sizeof(line), stdin) != NULL) {
    size_t len = strlen(line);
    if (len > 0U && line[len - 1U] == '\n') line[--len] = '\0';
    char *argv[MAX_ARGS];
    int argc = 0;
    for (char *tok = strtok(line, " "); tok != NULL && argc < MAX_ARGS; tok = strtok(NULL, " ")) argv[argc++] = tok;
    if (argc == 0) continue;
    femu_arena_reset_state(&arena);
    if (run(argv, argc, &arena) != 0) {
      puts("bad-request");
    }
    fflush(stdout);
  }
  femu_arena_destroy(&arena);
  return 0;
}
