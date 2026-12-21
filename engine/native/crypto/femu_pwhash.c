#include "femu_pwhash.h"
#include "femu_pwhash_scan.h"
#include "femu_pwhash_decide.h"
#include "femu_pwhash_step.h"

#include <stdlib.h>
#include <string.h>

#include "femu_crypto.h"

#include "femu_pwhash_tables.inc"

/* --- Bytes --- */

static void pw_wipe(void *p, size_t n) {
  volatile uint8_t *v = (volatile uint8_t *)p;
  while (n > 0U) v[--n] = 0U;
}

static void pw_free_wiped(void *p, size_t n) {
  if (p == NULL) return;
  pw_wipe(p, n);
  free(p);
}

/* `a || b` in fresh memory (`*out_len` bytes, at least 1 allocated); NULL when it cannot be allocated. */
static uint8_t *pw_concat(femu_slice_t a, femu_slice_t b, size_t *out_len) {
  if (!pw_concat_fits(a.len, b.len)) return NULL;
  uint8_t *buf = (uint8_t *)malloc(a.len + b.len + 1U);
  if (buf == NULL) return NULL;
  if (a.len > 0U) memcpy(buf, a.ptr, a.len);
  if (b.len > 0U) memcpy(buf + a.len, b.ptr, b.len);
  *out_len = a.len + b.len;
  return buf;
}

/* --- SHA-512 (FIPS 180-4) --- */

static void pw_sha512_block(uint64_t h[8], const uint8_t block[128]) {
  uint64_t w[80];
  for (size_t i = 0U; i < 16U; i++) w[i] = pw_be64(block + 8U * i);
  pw_sha512_schedule(w);
  uint64_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
  for (size_t i = 0U; i < 80U; i++) {
    uint64_t big1 = pw_rotr64(e, 14U) ^ pw_rotr64(e, 18U) ^ pw_rotr64(e, 41U);
    uint64_t ch = (e & f) ^ (~e & g);
    uint64_t t1 = hh + big1 + ch + kPwSha512K[i] + w[i];
    uint64_t big0 = pw_rotr64(a, 28U) ^ pw_rotr64(a, 34U) ^ pw_rotr64(a, 39U);
    uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint64_t t2 = big0 + maj;
    hh = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }
  h[0] += a;
  h[1] += b;
  h[2] += c;
  h[3] += d;
  h[4] += e;
  h[5] += f;
  h[6] += g;
  h[7] += hh;
}

void femu_saml_hash(femu_slice_t data, unsigned bits, uint8_t *out_digest) {
  /* SHA-384 uses the SHA-512 compression function with its own IV (FIPS 180-4 section 5.3.4). */
  static const uint64_t sha384_iv[8] = {
    0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
    0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL, 0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL
  };
  if (bits == 160U) { femu_sha1(data, out_digest); return; }
  if (bits == 256U) { femu_sha256(data, out_digest); return; }
  if (bits != 384U && bits != 512U) return;
  uint64_t h[8];
  memcpy(h, bits == 384U ? sha384_iv : kPwSha512Iv, sizeof(h));
  size_t off = 0U;
  for (; data.len - off >= 128U; off += 128U) pw_sha512_block(h, data.ptr + off);
  /* The tail, 0x80, zeros and the 128-bit big-endian bit length: one block, or two when the tail leaves no room. */
  uint8_t tail[256];
  size_t rest = data.len - off;
  memset(tail, 0, sizeof(tail));
  if (rest > 0U) memcpy(tail, data.ptr + off, rest);
  tail[rest] = 0x80U;
  size_t total = rest + 1U + 16U <= 128U ? 128U : 256U;
  pw_put_be64(tail + total - 16U, (uint64_t)data.len >> 61);
  pw_put_be64(tail + total - 8U, (uint64_t)data.len << 3);
  pw_sha512_block(h, tail);
  if (total == 256U) pw_sha512_block(h, tail + 128U);
  for (size_t i = 0U; i < bits / 64U; i++) pw_put_be64(out_digest + 8U * i, h[i]);
  pw_wipe(tail, sizeof(tail));
}

void femu_sha512(femu_slice_t data, uint8_t out_digest[FEMU_SHA512_DIGEST_BYTES]) {
  femu_saml_hash(data, 512U, out_digest);
}

/* --- Digest Families, HMAC (RFC 2104) and PBKDF2 (RFC 8018) --- */

size_t femu_pwhash_digest_len(femu_pwhash_family_t family) {
  switch (family) {
    case FEMU_PWHASH_FAMILY_MD5: return FEMU_MD5_DIGEST_BYTES;
    case FEMU_PWHASH_FAMILY_SHA1: return FEMU_SHA1_DIGEST_BYTES;
    case FEMU_PWHASH_FAMILY_SHA256: return FEMU_SHA256_DIGEST_BYTES;
    default: return FEMU_SHA512_DIGEST_BYTES;
  }
}

static void pw_digest(femu_pwhash_family_t family, femu_slice_t data, uint8_t out[FEMU_PWHASH_MAX_DIGEST_BYTES]) {
  switch (family) {
    case FEMU_PWHASH_FAMILY_MD5: femu_md5(data, out); break;
    case FEMU_PWHASH_FAMILY_SHA1: femu_sha1(data, out); break;
    case FEMU_PWHASH_FAMILY_SHA256: femu_sha256(data, out); break;
    default: femu_sha512(data, out); break;
  }
}

#define PW_HMAC_MAX_BLOCK 128U
#define PW_HMAC_STACK_MESSAGE 256U

bool femu_pwhash_hmac(femu_pwhash_family_t family, femu_slice_t key, femu_slice_t message,
                      uint8_t out_mac[FEMU_PWHASH_MAX_DIGEST_BYTES]) {
  size_t block = family == FEMU_PWHASH_FAMILY_SHA512 ? 128U : 64U;
  size_t dlen = femu_pwhash_digest_len(family);
  uint8_t k0[PW_HMAC_MAX_BLOCK];
  memset(k0, 0, sizeof(k0));
  if (key.len > block) {
    uint8_t kd[FEMU_PWHASH_MAX_DIGEST_BYTES];
    pw_digest(family, key, kd);
    memcpy(k0, kd, dlen);
    pw_wipe(kd, sizeof(kd));
  } else if (key.len > 0U) {
    memcpy(k0, key.ptr, key.len);
  }
  uint8_t stack[PW_HMAC_MAX_BLOCK + PW_HMAC_STACK_MESSAGE];
  uint8_t *inner = stack;
  if (message.len > PW_HMAC_STACK_MESSAGE) {
    if (message.len > SIZE_MAX - PW_HMAC_MAX_BLOCK) return false;
    inner = (uint8_t *)malloc(block + message.len);
    if (inner == NULL) {
      pw_wipe(k0, sizeof(k0));
      return false;
    }
  }
  pw_xor_pad(k0, block, 0x36U, inner);
  if (message.len > 0U) memcpy(inner + block, message.ptr, message.len);
  uint8_t inner_digest[FEMU_PWHASH_MAX_DIGEST_BYTES];
  pw_digest(family, femu_slice_from_bytes(inner, block + message.len), inner_digest);
  if (inner != stack) {
    pw_free_wiped(inner, block + message.len);
  } else {
    pw_wipe(stack, sizeof(stack));
  }
  uint8_t outer[PW_HMAC_MAX_BLOCK + FEMU_PWHASH_MAX_DIGEST_BYTES];
  pw_xor_pad(k0, block, 0x5cU, outer);
  memcpy(outer + block, inner_digest, dlen);
  pw_digest(family, femu_slice_from_bytes(outer, block + dlen), out_mac);
  pw_wipe(k0, sizeof(k0));
  pw_wipe(outer, sizeof(outer));
  pw_wipe(inner_digest, sizeof(inner_digest));
  return true;
}

bool femu_pwhash_pbkdf2(femu_pwhash_family_t family, femu_slice_t password, femu_slice_t salt, uint32_t rounds,
                        uint8_t *out, size_t out_len) {
  size_t dlen = femu_pwhash_digest_len(family);
  if (!pw_pbkdf2_params_ok(rounds, out_len, dlen)) return false;
  size_t first_len = 0U;
  uint8_t counter[4] = {0U, 0U, 0U, 0U};
  uint8_t *first = pw_concat(salt, femu_slice_from_bytes(counter, 4U), &first_len);
  if (first == NULL) return false;
  bool ok = true;
  uint8_t u[FEMU_PWHASH_MAX_DIGEST_BYTES], t[FEMU_PWHASH_MAX_DIGEST_BYTES];
  size_t done = 0U;
  for (uint32_t block_index = 1U; ok && done < out_len; block_index++) {
    pw_put_be32(first + salt.len, block_index);
    ok = femu_pwhash_hmac(family, password, femu_slice_from_bytes(first, first_len), u);
    memcpy(t, u, dlen);
    for (uint32_t i = 1U; ok && i < rounds; i++) {
      ok = femu_pwhash_hmac(family, password, femu_slice_from_bytes(u, dlen), u);
      pw_xor_bytes(t, u, dlen);
    }
    size_t take = out_len - done < dlen ? out_len - done : dlen;
    if (ok) memcpy(out + done, t, take);
    done += take;
  }
  pw_free_wiped(first, first_len + 1U);
  pw_wipe(u, sizeof(u));
  pw_wipe(t, sizeof(t));
  if (!ok) pw_wipe(out, out_len);
  return ok;
}

/* --- scrypt (RFC 7914) --- */

/* PBKDF2-HMAC-SHA256 with one iteration, streaming the (possibly large) salt. The two pads and the salt are
 * hashed once and every output block continues from those states: scrypt's first call writes megabytes from a short
 * salt and its second reads megabytes of salt, and the event loop waits for both. */
static void pw_pbkdf2_sha256_once(femu_slice_t password, const uint8_t *salt, size_t salt_len, uint8_t *out, size_t out_len) {
  uint8_t k0[64], pad[64];
  memset(k0, 0, sizeof(k0));
  if (password.len > 64U) {
    femu_sha256(password, k0);
  } else if (password.len > 0U) {
    memcpy(k0, password.ptr, password.len);
  }
  femu_sha256_ctx_t inner_salted, outer_keyed;
  for (size_t i = 0U; i < 64U; i++) pad[i] = k0[i] ^ 0x36U;
  femu_sha256_init(&inner_salted);
  femu_sha256_update(&inner_salted, pad, 64U);
  if (salt_len > 0U) femu_sha256_update(&inner_salted, salt, salt_len);
  for (size_t i = 0U; i < 64U; i++) pad[i] = k0[i] ^ 0x5cU;
  femu_sha256_init(&outer_keyed);
  femu_sha256_update(&outer_keyed, pad, 64U);
  size_t done = 0U;
  for (uint32_t block_index = 1U; done < out_len; block_index++) {
    femu_sha256_ctx_t ctx = inner_salted;
    uint8_t counter[4], inner[FEMU_SHA256_DIGEST_BYTES], t[FEMU_SHA256_DIGEST_BYTES];
    pw_put_be32(counter, block_index);
    femu_sha256_update(&ctx, counter, 4U);
    femu_sha256_final(&ctx, inner);
    ctx = outer_keyed;
    femu_sha256_update(&ctx, inner, sizeof(inner));
    femu_sha256_final(&ctx, t);
    size_t take = out_len - done < sizeof(t) ? out_len - done : sizeof(t);
    memcpy(out + done, t, take);
    done += take;
    pw_wipe(&ctx, sizeof(ctx));
    pw_wipe(inner, sizeof(inner));
    pw_wipe(t, sizeof(t));
  }
  pw_wipe(&inner_salted, sizeof(inner_salted));
  pw_wipe(&outer_keyed, sizeof(outer_keyed));
  pw_wipe(k0, sizeof(k0));
  pw_wipe(pad, sizeof(pad));
}

static void pw_salsa20_8(uint32_t b[16]) {
  uint32_t x[16];
  memcpy(x, b, sizeof(x));
#define PW_QR(a, b_, c, d)               \
  x[b_] ^= pw_rotl32(x[a] + x[d], 7U);   \
  x[c] ^= pw_rotl32(x[b_] + x[a], 9U);   \
  x[d] ^= pw_rotl32(x[c] + x[b_], 13U);  \
  x[a] ^= pw_rotl32(x[d] + x[c], 18U)
  for (int i = 0; i < 4; i++) {
    PW_QR(0, 4, 8, 12);
    PW_QR(5, 9, 13, 1);
    PW_QR(10, 14, 2, 6);
    PW_QR(15, 3, 7, 11);
    PW_QR(0, 1, 2, 3);
    PW_QR(5, 6, 7, 4);
    PW_QR(10, 11, 8, 9);
    PW_QR(15, 12, 13, 14);
  }
#undef PW_QR
  for (size_t i = 0U; i < 16U; i++) b[i] += x[i];
}

/* scryptBlockMix over `2r` 16-word blocks of `b`, with `y` as scratch of the same size. */
static void pw_scrypt_blockmix(uint32_t *b, uint32_t *y, size_t r) {
  uint32_t x[16];
  memcpy(x, b + (2U * r - 1U) * 16U, sizeof(x));
  for (size_t i = 0U; i < 2U * r; i++) {
    for (size_t k = 0U; k < 16U; k++) x[k] ^= b[i * 16U + k];
    pw_salsa20_8(x);
    memcpy(y + i * 16U, x, sizeof(x));
  }
  for (size_t i = 0U; i < r; i++) {
    memcpy(b + i * 16U, y + (2U * i) * 16U, 16U * sizeof(uint32_t));
    memcpy(b + (i + r) * 16U, y + (2U * i + 1U) * 16U, 16U * sizeof(uint32_t));
  }
}

/* scryptROMix over one `128r`-byte chunk; `v` holds `n` chunks of words, `x` and `y` one each. */
static void pw_scrypt_romix(uint8_t *chunk, size_t r, uint64_t n, uint32_t *v, uint32_t *x, uint32_t *y) {
  size_t words = 32U * r;
  for (size_t k = 0U; k < words; k++) x[k] = pw_le32(chunk + 4U * k);
  for (uint64_t i = 0ULL; i < n; i++) {
    memcpy(v + (size_t)i * words, x, words * sizeof(uint32_t));
    pw_scrypt_blockmix(x, y, r);
  }
  for (uint64_t i = 0ULL; i < n; i++) {
    const uint32_t *last = x + (2U * r - 1U) * 16U;
    uint64_t j = ((uint64_t)last[0] | ((uint64_t)last[1] << 32)) & (n - 1ULL);
    const uint32_t *vj = v + (size_t)j * words;
    for (size_t k = 0U; k < words; k++) x[k] ^= vj[k];
    pw_scrypt_blockmix(x, y, r);
  }
  for (size_t k = 0U; k < words; k++) pw_put_le32(chunk + 4U * k, x[k]);
}

bool femu_pwhash_scrypt(femu_slice_t password, femu_slice_t salt, uint8_t log_n, uint32_t r, uint32_t p,
                        uint8_t *out, size_t out_len) {
  _Static_assert(FEMU_PWHASH_MAX_WORK_BYTES == 134217728ULL, "pw_scrypt_params_ok assumes a 128 MiB work bound");
  if (!pw_scrypt_params_ok(log_n, r, p, out_len)) return false;
  uint64_t chunk_bytes = 128ULL * (uint64_t)r;
  uint64_t n = 1ULL << log_n;
  uint64_t v_bytes = chunk_bytes * n;
  uint64_t b_bytes = chunk_bytes * (uint64_t)p;
  uint8_t *b = (uint8_t *)malloc((size_t)b_bytes);
  uint32_t *v = (uint32_t *)malloc((size_t)v_bytes);
  uint32_t *xy = (uint32_t *)malloc((size_t)(2ULL * chunk_bytes));
  bool ok = b != NULL && v != NULL && xy != NULL;
  if (ok) {
    pw_pbkdf2_sha256_once(password, salt.ptr, salt.len, b, (size_t)b_bytes);
    for (uint32_t i = 0U; i < p; i++) {
      pw_scrypt_romix(b + (size_t)i * (size_t)chunk_bytes, (size_t)r, n, v, xy, xy + 32U * (size_t)r);
    }
    pw_pbkdf2_sha256_once(password, b, (size_t)b_bytes, out, out_len);
  }
  pw_free_wiped(b, (size_t)b_bytes);
  pw_free_wiped(v, (size_t)v_bytes);
  pw_free_wiped(xy, (size_t)(2ULL * chunk_bytes));
  return ok;
}

/* --- AES-256 in Counter Mode (FIPS 197, SP 800-38A) --- */

/* Multiplication by x in GF(2^8) modulo the AES polynomial (FIPS 197 section 4.2.1). */
static uint8_t pw_xtime(uint8_t x)
  _ensures((_Bool)_inline_pulse(UInt8.v $(return) == (if UInt8.v $(x) < 128 then 2 * UInt8.v $(x)
                                 else UInt32.v (UInt32.logxor (UInt32.uint_to_t (2 * UInt8.v $(x) - 256)) 27ul) % 256)))
{
  uint32_t doubled = (uint32_t)x * 2U;
  uint32_t reduced = (doubled >= 256U ? (doubled - 256U) ^ 27U : doubled);
  return (uint8_t)(reduced % 256U);
}

/* The 15 round keys of a 256-bit key. */
static void pw_aes256_expand(const uint8_t key[32], uint8_t rk[240]) {
  memcpy(rk, key, 32U);
  uint8_t rcon = 1U;
  for (size_t i = 32U; i < 240U; i += 4U) {
    uint8_t t[4];
    memcpy(t, rk + i - 4U, 4U);
    if (i % 32U == 0U) {
      uint8_t first = t[0];
      t[0] = (uint8_t)(kPwAesSbox[t[1]] ^ rcon);
      t[1] = kPwAesSbox[t[2]];
      t[2] = kPwAesSbox[t[3]];
      t[3] = kPwAesSbox[first];
      rcon = pw_xtime(rcon);
    } else if (i % 32U == 16U) {
      for (size_t k = 0U; k < 4U; k++) t[k] = kPwAesSbox[t[k]];
    }
    for (size_t k = 0U; k < 4U; k++) rk[i + k] = rk[i - 32U + k] ^ t[k];
  }
}

static void pw_aes256_encrypt_block(const uint8_t rk[240], const uint8_t in[16], uint8_t out[16]) {
  uint8_t s[16], t[16];
  for (size_t i = 0U; i < 16U; i++) s[i] = in[i] ^ rk[i];
  for (size_t round = 1U; round <= 14U; round++) {
    /* SubBytes and ShiftRows: column c, row r takes the byte of column c + r. */
    for (size_t c = 0U; c < 4U; c++) {
      for (size_t r = 0U; r < 4U; r++) t[4U * c + r] = kPwAesSbox[s[4U * ((c + r) % 4U) + r]];
    }
    if (round < 14U) {
      for (size_t c = 0U; c < 4U; c++) {
        uint8_t *col = t + 4U * c;
        uint8_t all = col[0] ^ col[1] ^ col[2] ^ col[3];
        uint8_t first = col[0];
        col[0] ^= all ^ pw_xtime(col[0] ^ col[1]);
        col[1] ^= all ^ pw_xtime(col[1] ^ col[2]);
        col[2] ^= all ^ pw_xtime(col[2] ^ col[3]);
        col[3] ^= all ^ pw_xtime(col[3] ^ first);
      }
    }
    for (size_t i = 0U; i < 16U; i++) s[i] = t[i] ^ rk[16U * round + i];
  }
  memcpy(out, s, 16U);
  pw_wipe(s, sizeof(s));
  pw_wipe(t, sizeof(t));
}

void femu_pwhash_aes256_ctr_zero_iv(const uint8_t key[32], uint8_t *data, size_t len) {
  uint8_t rk[240], counter[16], stream[16];
  pw_aes256_expand(key, rk);
  memset(counter, 0, sizeof(counter));
  for (size_t off = 0U; off < len; off += 16U) {
    pw_aes256_encrypt_block(rk, counter, stream);
    /* The counter block is one 128-bit big-endian integer. */
    size_t take = pw_ctr_take(len, off);
    for (size_t i = 0U; i < take; i++) data[off + i] ^= stream[i];
    for (size_t i = 16U; i > 0U; i--) {
      if (++counter[i - 1U] != 0U) break;
    }
  }
  pw_wipe(rk, sizeof(rk));
  pw_wipe(stream, sizeof(stream));
}

/* --- BLAKE2b (RFC 7693) --- */

typedef struct {
  uint64_t h[8];
  uint64_t count;
  uint8_t buf[128];
  size_t used;
  size_t out_len;
} pw_blake2b_t;

static const uint8_t kPwBlake2bSigma[12][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4}, {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13}, {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11}, {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5}, {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3}};

static void pw_blake2b_compress(pw_blake2b_t *s, const uint8_t block[128], bool last) {
  uint64_t m[16], v[16];
  for (size_t i = 0U; i < 16U; i++) m[i] = pw_le64(block + 8U * i);
  for (size_t i = 0U; i < 8U; i++) {
    v[i] = s->h[i];
    v[i + 8U] = kPwSha512Iv[i];
  }
  v[12] ^= s->count; /* Inputs stay below 2^64 bytes, so the counter's high word is zero. */
  if (last) v[14] = ~v[14];
#define PW_B2G(a, b, c, d, x, y)      \
  v[a] = v[a] + v[b] + (x);           \
  v[d] = pw_rotr64(v[d] ^ v[a], 32U); \
  v[c] = v[c] + v[d];                 \
  v[b] = pw_rotr64(v[b] ^ v[c], 24U); \
  v[a] = v[a] + v[b] + (y);           \
  v[d] = pw_rotr64(v[d] ^ v[a], 16U); \
  v[c] = v[c] + v[d];                 \
  v[b] = pw_rotr64(v[b] ^ v[c], 63U)
  for (size_t round = 0U; round < 12U; round++) {
    const uint8_t *g = kPwBlake2bSigma[round];
    PW_B2G(0, 4, 8, 12, m[g[0]], m[g[1]]);
    PW_B2G(1, 5, 9, 13, m[g[2]], m[g[3]]);
    PW_B2G(2, 6, 10, 14, m[g[4]], m[g[5]]);
    PW_B2G(3, 7, 11, 15, m[g[6]], m[g[7]]);
    PW_B2G(0, 5, 10, 15, m[g[8]], m[g[9]]);
    PW_B2G(1, 6, 11, 12, m[g[10]], m[g[11]]);
    PW_B2G(2, 7, 8, 13, m[g[12]], m[g[13]]);
    PW_B2G(3, 4, 9, 14, m[g[14]], m[g[15]]);
  }
#undef PW_B2G
  for (size_t i = 0U; i < 8U; i++) s->h[i] ^= v[i] ^ v[i + 8U];
  pw_wipe(m, sizeof(m));
  pw_wipe(v, sizeof(v));
}

static void pw_blake2b_init(pw_blake2b_t *s, size_t out_len) {
  memset(s, 0, sizeof(*s));
  memcpy(s->h, kPwSha512Iv, sizeof(s->h));
  s->h[0] ^= 0x01010000ULL ^ (uint64_t)out_len;
  s->out_len = out_len;
}

static void pw_blake2b_update(pw_blake2b_t *s, const uint8_t *data, size_t len) {
  for (size_t i = 0U; i < len; i++) {
    /* A full buffer is compressed only once more input follows: the last block is compressed by `final`. */
    if (s->used == 128U) {
      s->count += 128ULL;
      pw_blake2b_compress(s, s->buf, false);
      s->used = 0U;
    }
    s->buf[s->used++] = data[i];
  }
}

static void pw_blake2b_final(pw_blake2b_t *s, uint8_t *out) {
  s->count += (uint64_t)s->used;
  memset(s->buf + s->used, 0, 128U - s->used);
  pw_blake2b_compress(s, s->buf, true);
  uint8_t full[64];
  for (size_t i = 0U; i < 8U; i++) pw_put_le64(full + 8U * i, s->h[i]);
  memcpy(out, full, s->out_len);
  pw_wipe(full, sizeof(full));
  pw_wipe(s, sizeof(*s));
}

void femu_blake2b(femu_slice_t data, uint8_t *out, size_t out_len) {
  pw_blake2b_t s;
  pw_blake2b_init(&s, out_len);
  if (data.len > 0U) pw_blake2b_update(&s, data.ptr, data.len);
  pw_blake2b_final(&s, out);
}

/* --- Argon2 (RFC 9106) --- */

#define PW_ARGON2_BLOCK_WORDS 128U
#define PW_ARGON2_SYNC_POINTS 4U

/* H' (section 3.3): a BLAKE2b digest of any length over `LE32(out_len) || input`. */
static void pw_argon2_long_hash(const uint8_t *input, size_t input_len, uint8_t *out, size_t out_len) {
  uint8_t prefix[4];
  pw_put_le32(prefix, (uint32_t)out_len);
  pw_blake2b_t s;
  if (out_len <= 64U) {
    pw_blake2b_init(&s, out_len);
    pw_blake2b_update(&s, prefix, 4U);
    pw_blake2b_update(&s, input, input_len);
    pw_blake2b_final(&s, out);
    return;
  }
  uint8_t v[64];
  pw_blake2b_init(&s, 64U);
  pw_blake2b_update(&s, prefix, 4U);
  pw_blake2b_update(&s, input, input_len);
  pw_blake2b_final(&s, v);
  memcpy(out, v, 32U);
  size_t done = 32U;
  while (out_len - done > 64U) {
    femu_blake2b(femu_slice_from_bytes(v, 64U), v, 64U);
    memcpy(out + done, v, 32U);
    done += 32U;
  }
  femu_blake2b(femu_slice_from_bytes(v, 64U), out + done, out_len - done);
  pw_wipe(v, sizeof(v));
}

#define PW_A2G(a, b, c, d)        \
  a = pw_bla(a, b);               \
  d = pw_rotr64(d ^ a, 32U);      \
  c = pw_bla(c, d);               \
  b = pw_rotr64(b ^ c, 24U);      \
  a = pw_bla(a, b);               \
  d = pw_rotr64(d ^ a, 16U);      \
  c = pw_bla(c, d);               \
  b = pw_rotr64(b ^ c, 63U)

static void pw_argon2_round(uint64_t *v0, uint64_t *v1, uint64_t *v2, uint64_t *v3, uint64_t *v4, uint64_t *v5, uint64_t *v6,
                            uint64_t *v7, uint64_t *v8, uint64_t *v9, uint64_t *v10, uint64_t *v11, uint64_t *v12,
                            uint64_t *v13, uint64_t *v14, uint64_t *v15) {
  PW_A2G(*v0, *v4, *v8, *v12);
  PW_A2G(*v1, *v5, *v9, *v13);
  PW_A2G(*v2, *v6, *v10, *v14);
  PW_A2G(*v3, *v7, *v11, *v15);
  PW_A2G(*v0, *v5, *v10, *v15);
  PW_A2G(*v1, *v6, *v11, *v12);
  PW_A2G(*v2, *v7, *v8, *v13);
  PW_A2G(*v3, *v4, *v9, *v14);
}

/* The compression G (section 3.5): `next = (with_xor ? next : 0) ^ R ^ P(R)` with `R = prev ^ ref`. */
static void pw_argon2_fill_block(const uint64_t *prev, const uint64_t *ref, uint64_t *next, bool with_xor) {
  uint64_t r[PW_ARGON2_BLOCK_WORDS], keep[PW_ARGON2_BLOCK_WORDS];
  uint64_t mask = pw_select_mask(with_xor);
  for (size_t i = 0U; i < PW_ARGON2_BLOCK_WORDS; i++) {
    r[i] = prev[i] ^ ref[i];
    keep[i] = r[i] ^ (next[i] & mask);
  }
  for (size_t i = 0U; i < 8U; i++) {
    uint64_t *q = r + 16U * i;
    pw_argon2_round(q, q + 1, q + 2, q + 3, q + 4, q + 5, q + 6, q + 7, q + 8, q + 9, q + 10, q + 11, q + 12, q + 13, q + 14,
                    q + 15);
  }
  for (size_t i = 0U; i < 8U; i++) {
    uint64_t *q = r + 2U * i;
    pw_argon2_round(q, q + 1, q + 16, q + 17, q + 32, q + 33, q + 48, q + 49, q + 64, q + 65, q + 80, q + 81, q + 96, q + 97,
                    q + 112, q + 113);
  }
  for (size_t i = 0U; i < PW_ARGON2_BLOCK_WORDS; i++) next[i] = keep[i] ^ r[i];
}

typedef _plain struct {
  uint64_t *memory;
  uint32_t version;
  uint32_t passes;
  uint32_t lanes;
  uint32_t lane_length;
  uint32_t segment_length;
  uint32_t memory_blocks;
  femu_argon2_variant_t variant;
} pw_argon2_t;

/* The index within `ref_lane` a block refers to (section 3.4.2). */
static uint32_t pw_argon2_index_alpha(const pw_argon2_t *a, uint32_t pass, uint32_t slice, uint32_t index, uint32_t j1,
                                      bool same_lane)
  _requires(a->segment_length >= 2 && a->segment_length <= 16777216 && a->lane_length == 4 * a->segment_length && slice < 4)
  _requires(index < a->segment_length && ((pass == 0 && slice == 0) ==> index >= 2))
  _ensures((_specint)return == (_specint)_inline_pulse(FemuPwhashDecide.ref_index (UInt32.v $(a->lane_length))
             (UInt32.v $(a->segment_length)) (UInt32.v $(pass)) (UInt32.v $(slice)) (UInt32.v $(index)) (UInt32.v $(j1))
             (if $(same_lane) then 1 else 0)))
  _ensures(return < a->lane_length)
{
  return pw_argon2_ref_index(a->lane_length, a->segment_length, pass, slice, index, j1, same_lane);
}

static void pw_argon2_next_addresses(uint64_t *address, uint64_t *input, const uint64_t *zero) {
  input[6]++;
  pw_argon2_fill_block(zero, input, address, false);
  pw_argon2_fill_block(zero, address, address, false);
}

static void pw_argon2_fill_segment(const pw_argon2_t *a, uint32_t pass, uint32_t lane, uint32_t slice) {
  bool independent = pw_argon2_independent((uint32_t)a->variant, pass, slice);
  uint64_t zero[PW_ARGON2_BLOCK_WORDS], input[PW_ARGON2_BLOCK_WORDS], address[PW_ARGON2_BLOCK_WORDS];
  if (independent) {
    memset(zero, 0, sizeof(zero));
    memset(input, 0, sizeof(input));
    input[0] = pass;
    input[1] = lane;
    input[2] = slice;
    input[3] = a->memory_blocks;
    input[4] = a->passes;
    input[5] = (uint64_t)a->variant;
  }
  uint32_t start = 0U;
  if (pass == 0U && slice == 0U) {
    start = 2U;
    if (independent) pw_argon2_next_addresses(address, input, zero);
  }
  uint32_t current = lane * a->lane_length + slice * a->segment_length + start;
  for (uint32_t i = start; i < a->segment_length; i++, current++) {
    uint32_t previous = pw_argon2_previous(current, a->lane_length);
    uint64_t random;
    if (independent) {
      if (i % PW_ARGON2_BLOCK_WORDS == 0U) pw_argon2_next_addresses(address, input, zero);
      random = address[i % PW_ARGON2_BLOCK_WORDS];
    } else {
      random = a->memory[(size_t)previous * PW_ARGON2_BLOCK_WORDS];
    }
    uint32_t ref_lane = pw_argon2_ref_lane(random, a->lanes, lane, pass == 0U && slice == 0U);
    uint32_t ref_index = pw_argon2_index_alpha(a, pass, slice, i, (uint32_t)random, ref_lane == lane);
    const uint64_t *ref = a->memory + ((size_t)ref_lane * a->lane_length + ref_index) * PW_ARGON2_BLOCK_WORDS;
    uint64_t *next = a->memory + (size_t)current * PW_ARGON2_BLOCK_WORDS;
    /* Version 1.0 overwrites in every pass; 1.3 XORs into the block from the second pass on. */
    pw_argon2_fill_block(a->memory + (size_t)previous * PW_ARGON2_BLOCK_WORDS, ref, next, pw_argon2_xor_into(a->version, pass));
  }
}

static void pw_blake2b_update_le32(pw_blake2b_t *s, uint32_t v) {
  uint8_t b[4];
  pw_put_le32(b, v);
  pw_blake2b_update(s, b, 4U);
}

static void pw_blake2b_update_field(pw_blake2b_t *s, femu_slice_t field) {
  pw_blake2b_update_le32(s, (uint32_t)field.len);
  if (field.len > 0U) pw_blake2b_update(s, field.ptr, field.len);
}

bool femu_pwhash_argon2(femu_argon2_variant_t variant, uint32_t version, uint32_t iterations, uint32_t memory_kib,
                        uint32_t parallelism, femu_slice_t password, femu_slice_t salt, femu_slice_t secret,
                        femu_slice_t associated_data, uint8_t *out, size_t out_len) {
  _Static_assert(FEMU_PWHASH_MAX_WORK_BYTES == 131072ULL * 1024ULL, "pw_argon2_geometry assumes a 128 MiB work bound");
  uint32_t segment = 0U;
  if (!pw_argon2_geometry(version, iterations, memory_kib, parallelism, salt.len, out_len, password.len, secret.len,
                          associated_data.len, &segment)) {
    return false;
  }
  pw_argon2_t a;
  a.variant = variant;
  a.version = version;
  a.passes = iterations;
  a.lanes = parallelism;
  a.segment_length = segment;
  a.lane_length = segment * PW_ARGON2_SYNC_POINTS;
  a.memory_blocks = a.lane_length * parallelism;
  size_t bytes = (size_t)a.memory_blocks * PW_ARGON2_BLOCK_WORDS * sizeof(uint64_t);
  a.memory = (uint64_t *)malloc(bytes);
  if (a.memory == NULL) return false;

  /* H0 and the first two blocks of every lane (section 3.2, steps 1 to 4). */
  uint8_t h0[72];
  pw_blake2b_t s;
  pw_blake2b_init(&s, 64U);
  pw_blake2b_update_le32(&s, parallelism);
  pw_blake2b_update_le32(&s, (uint32_t)out_len);
  pw_blake2b_update_le32(&s, memory_kib);
  pw_blake2b_update_le32(&s, iterations);
  pw_blake2b_update_le32(&s, version);
  pw_blake2b_update_le32(&s, (uint32_t)variant);
  pw_blake2b_update_field(&s, password);
  pw_blake2b_update_field(&s, salt);
  pw_blake2b_update_field(&s, secret);
  pw_blake2b_update_field(&s, associated_data);
  pw_blake2b_final(&s, h0);
  uint8_t block_bytes[PW_ARGON2_BLOCK_WORDS * 8U];
  for (uint32_t lane = 0U; lane < a.lanes; lane++) {
    for (uint32_t first = 0U; first < 2U; first++) {
      pw_put_le32(h0 + 64U, first);
      pw_put_le32(h0 + 68U, lane);
      pw_argon2_long_hash(h0, sizeof(h0), block_bytes, sizeof(block_bytes));
      pw_load_block(block_bytes, a.memory + ((size_t)lane * a.lane_length + first) * PW_ARGON2_BLOCK_WORDS);
    }
  }
  for (uint32_t pass = 0U; pass < a.passes; pass++) {
    for (uint32_t slice = 0U; slice < PW_ARGON2_SYNC_POINTS; slice++) {
      for (uint32_t lane = 0U; lane < a.lanes; lane++) pw_argon2_fill_segment(&a, pass, lane, slice);
    }
  }
  /* The tag: H' over the XOR of every lane's last block. */
  uint64_t final_block[PW_ARGON2_BLOCK_WORDS];
  memset(final_block, 0, sizeof(final_block));
  for (uint32_t lane = 0U; lane < a.lanes; lane++) {
    pw_xor_block(final_block, a.memory + ((size_t)lane * a.lane_length + a.lane_length - 1U) * PW_ARGON2_BLOCK_WORDS);
  }
  pw_store_block(final_block, block_bytes);
  pw_argon2_long_hash(block_bytes, sizeof(block_bytes), out, out_len);
  pw_wipe(h0, sizeof(h0));
  pw_wipe(block_bytes, sizeof(block_bytes));
  pw_wipe(final_block, sizeof(final_block));
  pw_free_wiped(a.memory, bytes);
  return true;
}

/* --- bcrypt (Provos and Mazieres, 1999) --- */

typedef struct {
  uint32_t p[18];
  uint32_t s[4][256];
} pw_blowfish_t;

static void pw_blowfish_encrypt(const pw_blowfish_t *b, uint32_t *left, uint32_t *right) {
  uint32_t l = *left, r = *right;
  for (size_t i = 0U; i < 16U; i += 2U) {
    l ^= b->p[i];
    r ^= ((b->s[0][l >> 24] + b->s[1][(l >> 16) & 0xFFU]) ^ b->s[2][(l >> 8) & 0xFFU]) + b->s[3][l & 0xFFU];
    r ^= b->p[i + 1U];
    l ^= ((b->s[0][r >> 24] + b->s[1][(r >> 16) & 0xFFU]) ^ b->s[2][(r >> 8) & 0xFFU]) + b->s[3][r & 0xFFU];
  }
  *left = r ^ b->p[17];
  *right = l ^ b->p[16];
}

/* The next big-endian word of `data` read cyclically from `*pos`. */
static uint32_t pw_blowfish_stream_word(const uint8_t *data, size_t len, size_t *pos) {
  uint32_t word = 0U;
  for (size_t i = 0U; i < 4U; i++) {
    word = (word << 8) | data[*pos];
    *pos = (*pos + 1U) % len;
  }
  return word;
}

/* The key schedule with `key`, and with `salt` (16 bytes) mixed into the encrypted stream when it is not NULL. */
static void pw_blowfish_expand(pw_blowfish_t *b, const uint8_t *salt, const uint8_t *key, size_t key_len) {
  size_t pos = 0U;
  for (size_t i = 0U; i < 18U; i++) b->p[i] ^= pw_blowfish_stream_word(key, key_len, &pos);
  uint32_t l = 0U, r = 0U;
  size_t salt_pos = 0U;
  for (size_t i = 0U; i < 18U + 4U * 256U; i += 2U) {
    if (salt != NULL) {
      l ^= pw_blowfish_stream_word(salt, 16U, &salt_pos);
      r ^= pw_blowfish_stream_word(salt, 16U, &salt_pos);
    }
    pw_blowfish_encrypt(b, &l, &r);
    size_t box = 0U, index = 0U;
    if (pw_blowfish_in_p(i, &box, &index)) {
      b->p[index] = l;
      b->p[index + 1U] = r;
    } else {
      b->s[box][index] = l;
      b->s[box][index + 1U] = r;
    }
  }
}

/* The 24 bytes bcrypt derives from a key of 1 to 72 bytes; `false` when its state cannot be allocated. */
static bool pw_bcrypt_raw(uint32_t cost, const uint8_t salt[16], const uint8_t *key, size_t key_len, uint8_t out[24]) {
  pw_blowfish_t *b = (pw_blowfish_t *)malloc(sizeof(pw_blowfish_t));
  if (b == NULL) return false;
  memcpy(b->p, kPwBlowfishP, sizeof(b->p));
  memcpy(b->s, kPwBlowfishS, sizeof(b->s));
  pw_blowfish_expand(b, salt, key, key_len);
  for (uint64_t i = 0ULL; i < (1ULL << cost); i++) {
    pw_blowfish_expand(b, NULL, key, key_len);
    pw_blowfish_expand(b, NULL, salt, 16U);
  }
  /* "OrpheanBeholderScryDoubt" as big-endian words. */
  static const uint32_t kText[6] = {0x4F727068U, 0x65616E42U, 0x65686F6CU, 0x64657253U, 0x63727944U, 0x6F756274U};
  for (size_t w = 0U; w < 6U; w += 2U) {
    uint32_t l = kText[w], r = kText[w + 1U];
    for (int i = 0; i < 64; i++) pw_blowfish_encrypt(b, &l, &r);
    pw_put_be32(out + 4U * w, l);
    pw_put_be32(out + 4U * w + 4U, r);
  }
  pw_free_wiped(b, sizeof(*b));
  return true;
}

/* bcrypt's base64 (`./A-Za-z0-9`, no padding): `chars` characters into `out_len` bytes, with the unused low bits of
 * the last character zero. */
static bool pw_bcrypt_base64_decode(const uint8_t *text, size_t chars, uint8_t *out, size_t out_len) {
  uint32_t bits = 0U;
  unsigned count = 0U;
  size_t written = 0U;
  for (size_t i = 0U; i < chars; i++) {
    uint8_t c = text[i];
    uint32_t value;
    if (c == '.') {
      value = 0U;
    } else if (c == '/') {
      value = 1U;
    } else if (c >= 'A' && c <= 'Z') {
      value = 2U + (uint32_t)(c - 'A');
    } else if (c >= 'a' && c <= 'z') {
      value = 28U + (uint32_t)(c - 'a');
    } else if (c >= '0' && c <= '9') {
      value = 54U + (uint32_t)(c - '0');
    } else {
      return false;
    }
    bits = (bits << 6) | value;
    count += 6U;
    if (count >= 8U) {
      count -= 8U;
      if (written == out_len) return false;
      out[written++] = (uint8_t)(bits >> count);
    }
  }
  return written == out_len && (bits & ((1U << count) - 1U)) == 0U;
}

/* The non-empty `$`-separated tokens of `hash`; `false` unless there are exactly `want`. */
static bool pw_bcrypt_tokens(femu_slice_t hash, femu_slice_t *tokens, size_t want) {
  size_t count = 0U, at = 0U, end = 0U;
  while (hash.len > 0U && (at = pw_token_at(hash.ptr, hash.len, at, &end)) < hash.len) {
    if (count < want) tokens[count] = femu_slice_from_bytes(hash.ptr + at, end - at);
    count++;
    at = end;
  }
  return count == want;
}

/* A decimal `u32` as Rust's `str::parse` reads it: an optional `+`, then digits, no overflow. */
static bool pw_parse_u32(femu_slice_t text, uint32_t *out) {
  size_t i = text.len > 0U && text.ptr[0] == '+' ? 1U : 0U;
  if (i == text.len) return false;
  uint64_t v = 0ULL;
  for (; i < text.len; i++) {
    if (text.ptr[i] < '0' || text.ptr[i] > '9') return false;
    v = v * 10ULL + (uint64_t)(text.ptr[i] - '0');
    if (v > 0xFFFFFFFFULL) return false;
  }
  *out = (uint32_t)v;
  return true;
}

bool femu_pwhash_bcrypt_verify(femu_slice_t password, femu_slice_t hash) {
  femu_slice_t tokens[3];
  uint32_t cost = 0U;
  if (!pw_bcrypt_tokens(hash, tokens, 3U)) return false;
  bool cost_read = pw_parse_u32(tokens[1], &cost);
  if (!pw_bcrypt_shape_ok(tokens[0].ptr, tokens[0].len, cost_read, cost, tokens[2].len)) return false;
  uint8_t salt[16], stored[23], derived[24], key[72];
  if (!pw_bcrypt_base64_decode(tokens[2].ptr, 22U, salt, sizeof(salt)) ||
      !pw_bcrypt_base64_decode(tokens[2].ptr + 22U, 31U, stored, sizeof(stored))) {
    return false;
  }
  size_t key_len = pw_bcrypt_key(password.ptr, password.len, key);
  bool equal = pw_bcrypt_raw(cost, salt, key, key_len, derived) &&
               femu_ct_slice_eq(femu_slice_from_bytes(stored, sizeof(stored)), femu_slice_from_bytes(derived, sizeof(stored)));
  pw_wipe(key, sizeof(key));
  pw_wipe(derived, sizeof(derived));
  return equal;
}

/* --- Base64 as proto3 JSON Reads `bytes` --- */

bool femu_pwhash_base64_valid(femu_slice_t text) {
  size_t len = text.len;
  while (len > 0U && text.ptr[len - 1U] == '=') len--;
  for (size_t i = 0U; i < len; i++) {
    if (pw_base64_value(text.ptr[i]) == 64U) return false;
  }
  return len % 4U != 1U;
}

bool femu_pwhash_base64_decode(femu_slice_t text, femu_arena_t *arena, femu_slice_t *out_raw) {
  if (!femu_pwhash_base64_valid(text)) return false;
  size_t len = text.len;
  while (len > 0U && text.ptr[len - 1U] == '=') len--;
  uint8_t *out = (uint8_t *)femu_arena_alloc(arena, len / 4U * 3U + 3U);
  if (out == NULL) return false;
  uint32_t bits = 0U;
  unsigned count = 0U;
  size_t written = 0U;
  for (size_t i = 0U; i < len; i++) {
    bits = ((bits << 6) | pw_base64_value(text.ptr[i])) & 0xFFFFFFU;
    count += 6U;
    if (count >= 8U) {
      count -= 8U;
      out[written++] = (uint8_t)(bits >> count);
    }
  }
  *out_raw = femu_slice_from_bytes(out, written);
  return true;
}

/* --- The Spec of a Request (`spec_from_options`) --- */

static const femu_json_val_t *pw_member(const femu_json_val_t *obj, const char *name) {
  return obj != NULL && obj->kind == FEMU_JSON_OBJECT ? femu_json_object_get(obj, femu_slice_from_cstr(name)) : NULL;
}

/* A member that is a non-negative integer within `max` (serde's `as_u64`, then the narrowing). */
static bool pw_uint_member(const femu_json_val_t *obj, const char *name, uint64_t max, uint64_t *out) {
  const femu_json_val_t *v = pw_member(obj, name);
  if (v == NULL || v->kind != FEMU_JSON_INT64 || v->u.int64_val < 0LL || (uint64_t)v->u.int64_val > max) return false;
  *out = (uint64_t)v->u.int64_val;
  return true;
}

/* The pw_name_code of a string member, or 0 for an absent or non-string one. */
static uint8_t pw_text_code(const femu_json_val_t *v) {
  return v != NULL && v->kind == FEMU_JSON_STRING ? pw_name_code(v->u.str_val.ptr, v->u.str_val.len) : 0U;
}

/* A base64 member's bytes; empty when it is absent, not a string or not base64. `false` when the arena is exhausted. */
static bool pw_bytes_member(const femu_json_val_t *obj, const char *name, femu_arena_t *arena, femu_slice_t *out, bool *decoded) {
  const femu_json_val_t *v = pw_member(obj, name);
  *out = femu_slice_from_bytes((const uint8_t *)"", 0U);
  *decoded = false;
  if (v == NULL || v->kind != FEMU_JSON_STRING || !femu_pwhash_base64_valid(v->u.str_val)) return true;
  *decoded = true;
  return femu_pwhash_base64_decode(v->u.str_val, arena, out);
}

/* MD5 and SHA take 0 to 8192 rounds; absent or null is 0. */
static bool pw_digest_rounds(const femu_json_val_t *options, uint32_t *out) {
  const femu_json_val_t *v = pw_member(options, "rounds");
  uint64_t n = 0ULL;
  if (v != NULL && v->kind != FEMU_JSON_NULL && !pw_uint_member(options, "rounds", FEMU_PWHASH_MAX_DIGEST_ROUNDS, &n)) return false;
  *out = (uint32_t)n;
  return true;
}

static bool pw_order(const femu_json_val_t *options, bool default_salt_first) {
  const femu_json_val_t *v = pw_member(options, "passwordHashOrder");
  uint8_t code = pw_text_code(v);
  if (code == 19U) return true;  /* SALT_AND_PASSWORD */
  if (code == 20U) return false; /* PASSWORD_AND_SALT */
  return default_salt_first;
}

static const char *pw_standard_scrypt_spec(const femu_json_val_t *options, femu_pwhash_spec_t *out) {
  uint64_t cost = 0U, block_size = 0U, parallelization = 0U, dk_len = 0U;
  /* `cpuMemCost` is a power of two above 1 (any `u64` is read; one too large fails the bounds below). */
  const femu_json_val_t *v = pw_member(options, "cpuMemCost");
  if (v == NULL || v->kind != FEMU_JSON_INT64 || v->u.int64_val <= 1LL) return "INVALID_HASH_PARAMETER";
  cost = (uint64_t)v->u.int64_val;
  uint8_t log_n = pw_log2_exact(cost);
  if (log_n == 64U) return "INVALID_HASH_PARAMETER";
  bool ok_bs = pw_uint_member(options, "blockSize", 0xFFFFFFFFULL, &block_size);
  bool ok_par = pw_uint_member(options, "parallelization", 0xFFFFFFFFULL, &parallelization);
  bool ok_dk = pw_uint_member(options, "dkLen", FEMU_PWHASH_MAX_STANDARD_SCRYPT_DK_LEN, &dk_len);
  if (!pw_count_ok(ok_bs, block_size) ||
      !pw_count_ok(ok_par, parallelization) ||
      !pw_count_ok(ok_dk, dk_len)) {
    return "INVALID_HASH_PARAMETER";
  }
  out->algorithm = FEMU_PWHASH_STANDARD_SCRYPT;
  out->log_n = log_n;
  out->block_size = (uint32_t)block_size;
  out->parallelization = (uint32_t)parallelization;
  out->dk_len = (uint32_t)dk_len;
  return femu_pwhash_within_work_bounds(out, femu_slice_from_bytes(NULL, 0U)) ? NULL : "INVALID_HASH_PARAMETER";
}

static const char *pw_argon2_spec(const femu_json_val_t *options, femu_arena_t *arena, femu_pwhash_spec_t *out) {
  const femu_json_val_t *params = pw_member(options, "argon2Parameters");
  static const char *const refusals[] = {NULL, "INVALID_ARGON2_MEMORY_COST", "INVALID_ARGON2_ITERATIONS",
                                         "INVALID_ARGON2_PARALLELISM", "INVALID_ARGON2_HASH_LENGTH"};
  uint64_t memory = 0U, iterations = 0U, parallelism = 0U, hash_len = 0U;
  /* The documentation says a hash length of 4 to 1024; production accepted 3 (such a hash never matches). */
  bool ok_mem = pw_uint_member(params, "memoryCostKib", FEMU_PWHASH_MAX_ARGON2_MEMORY_KIB, &memory);
  bool ok_iter = pw_uint_member(params, "iterations", FEMU_PWHASH_MAX_ARGON2_ITERATIONS, &iterations);
  bool ok_par = pw_uint_member(params, "parallelism", FEMU_PWHASH_MAX_ARGON2_PARALLELISM, &parallelism);
  bool ok_hlen = pw_uint_member(params, "hashLengthBytes", FEMU_PWHASH_MAX_ARGON2_HASH_LEN, &hash_len);
  uint8_t refusal = pw_argon2_refusal(ok_mem, memory, ok_iter, iterations, ok_par, parallelism, ok_hlen, hash_len);
  if (refusal != 0U) return refusals[refusal];
  static const femu_argon2_variant_t variants[] = {FEMU_ARGON2_ID, FEMU_ARGON2_I, FEMU_ARGON2_D};
  uint8_t type = pw_text_code(pw_member(params, "hashType")); /* 15 ARGON2_ID, 16 ARGON2_I, 17 ARGON2_D */
  if (type < 15U || type > 17U) return "INVALID_ARGON2_HASH_TYPE";
  out->variant = variants[type - 15U];
  out->version = pw_text_code(pw_member(params, "version")) == 18U ? 0x10U : 0x13U; /* 18 VERSION_10 */
  bool decoded = false;
  const femu_json_val_t *data = pw_member(params, "associatedData");
  if (!pw_bytes_member(params, "associatedData", arena, &out->associated_data, &decoded)) return "";
  if (data != NULL && data->kind == FEMU_JSON_STRING && !decoded) return "INVALID_ARGON2_ASSOCIATED_DATA";
  out->algorithm = FEMU_PWHASH_ARGON2;
  out->memory_kib = (uint32_t)memory;
  out->iterations = (uint32_t)iterations;
  out->parallelism = (uint32_t)parallelism;
  out->hash_len = (uint32_t)hash_len;
  return NULL;
}

const char *femu_pwhash_spec_from_options(const femu_json_val_t *options, femu_arena_t *arena, femu_pwhash_spec_t *out) {
  memset(out, 0, sizeof(*out));
  out->key = out->separator = out->associated_data = femu_slice_from_bytes((const uint8_t *)"", 0U);
  const femu_json_val_t *algorithm = pw_member(options, "hashAlgorithm");
  if (algorithm == NULL || algorithm->kind != FEMU_JSON_STRING) return "MISSING_HASH_ALGORITHM";
  bool decoded = false;
  uint64_t n = 0U;
  /* The digest family of the codes 1 to 10 of pw_name_code (MD5, SHA*, HMAC_*, PBKDF*). */
  static const femu_pwhash_family_t families[] = {
      FEMU_PWHASH_FAMILY_MD5,    FEMU_PWHASH_FAMILY_MD5,    FEMU_PWHASH_FAMILY_SHA1,   FEMU_PWHASH_FAMILY_SHA256,
      FEMU_PWHASH_FAMILY_SHA512, FEMU_PWHASH_FAMILY_MD5,    FEMU_PWHASH_FAMILY_SHA1,   FEMU_PWHASH_FAMILY_SHA256,
      FEMU_PWHASH_FAMILY_SHA512, FEMU_PWHASH_FAMILY_SHA1,   FEMU_PWHASH_FAMILY_SHA256};
  uint8_t code = pw_name_code(algorithm->u.str_val.ptr, algorithm->u.str_val.len);
  switch (code) {
    case 1U: /* MD5 */
      out->algorithm = FEMU_PWHASH_MD5;
      return pw_digest_rounds(options, &out->rounds) ? NULL : "INVALID_HASH_ROUNDS";
    case 2U: case 3U: case 4U: /* SHA1, SHA256, SHA512 */
      out->algorithm = FEMU_PWHASH_SHA;
      out->family = families[code];
      out->salt_first = pw_order(options, true);
      return pw_digest_rounds(options, &out->rounds) ? NULL : "INVALID_HASH_ROUNDS";
    case 5U: case 6U: case 7U: case 8U: /* HMAC_MD5, HMAC_SHA1, HMAC_SHA256, HMAC_SHA512 */
      out->algorithm = FEMU_PWHASH_HMAC;
      out->family = families[code];
      out->salt_first = pw_order(options, false);
      if (!pw_bytes_member(options, "signerKey", arena, &out->key, &decoded)) return "";
      return pw_hmac_key_missing(out->key.len, out->family == FEMU_PWHASH_FAMILY_SHA512) ? "EMPTY_HASH_KEY" : NULL;
    case 9U: case 10U: /* PBKDF_SHA1, PBKDF2_SHA256 */ {
      out->algorithm = FEMU_PWHASH_PBKDF;
      out->family = families[code];
      bool ok_r = pw_uint_member(options, "rounds", FEMU_PWHASH_MAX_PBKDF_ROUNDS, &n);
      if (!pw_count_ok(ok_r, n)) return "INVALID_HASH_ROUNDS";
      out->rounds = (uint32_t)n;
      return NULL;
    }
    case 11U: /* SCRYPT */ {
      out->algorithm = FEMU_PWHASH_FIREBASE_SCRYPT;
      if (!pw_bytes_member(options, "signerKey", arena, &out->key, &decoded) ||
          !pw_bytes_member(options, "saltSeparator", arena, &out->separator, &decoded)) {
        return "";
      }
      bool ok_r = pw_uint_member(options, "rounds", FEMU_PWHASH_MAX_FIREBASE_SCRYPT_ROUNDS, &n);
      if (!pw_count_ok(ok_r, n)) {
        return "INVALID_HASH_ROUNDS";
      }
      out->rounds = (uint32_t)n;
      bool ok_mc = pw_uint_member(options, "memoryCost", FEMU_PWHASH_MAX_FIREBASE_SCRYPT_MEMORY_COST, &n);
      if (!pw_count_ok(ok_mc, n)) {
        return "INVALID_HASH_MEMORY_COSTS";
      }
      out->memory_cost = (uint8_t)n;
      return NULL;
    }
    case 12U: return pw_standard_scrypt_spec(options, out); /* STANDARD_SCRYPT */
    case 13U: /* BCRYPT */
      out->algorithm = FEMU_PWHASH_BCRYPT;
      return NULL;
    case 14U: return pw_argon2_spec(options, arena, out); /* ARGON2 */
    default: return "INVALID_HASH_ALGORITHM";
  }
}

/* --- Work Bounds and Verification --- */

bool femu_pwhash_within_work_bounds(const femu_pwhash_spec_t *spec, femu_slice_t hash) {
  switch (spec->algorithm) {
    case FEMU_PWHASH_MD5:
    case FEMU_PWHASH_SHA: return spec->rounds <= FEMU_PWHASH_MAX_DIGEST_ROUNDS;
    case FEMU_PWHASH_HMAC: return true;
    case FEMU_PWHASH_PBKDF:
      return spec->rounds >= 1U && spec->rounds <= FEMU_PWHASH_MAX_PBKDF_ROUNDS && hash.len <= FEMU_PWHASH_MAX_PBKDF_OUTPUT_BYTES;
    case FEMU_PWHASH_FIREBASE_SCRYPT:
      return spec->rounds >= 1U && spec->rounds <= FEMU_PWHASH_MAX_FIREBASE_SCRYPT_ROUNDS && spec->memory_cost >= 1U &&
             spec->memory_cost <= FEMU_PWHASH_MAX_FIREBASE_SCRYPT_MEMORY_COST;
    case FEMU_PWHASH_STANDARD_SCRYPT: {
      /* 128 * blockSize * N within the block-memory bound (so the shift and the products cannot overflow), and that
       * times the parallelization within the work bound. */
      if (spec->log_n > 25U) return false;
      uint64_t memory = (128ULL << spec->log_n) * (uint64_t)spec->block_size;
      return memory <= FEMU_PWHASH_MAX_STANDARD_SCRYPT_MEMORY_BYTES && spec->parallelization >= 1U &&
             spec->parallelization <= FEMU_PWHASH_MAX_STANDARD_SCRYPT_PARALLELIZATION &&
             memory * (uint64_t)spec->parallelization <= FEMU_PWHASH_MAX_STANDARD_SCRYPT_WORK_BYTES && spec->dk_len >= 1U &&
             spec->dk_len <= FEMU_PWHASH_MAX_STANDARD_SCRYPT_DK_LEN;
    }
    case FEMU_PWHASH_BCRYPT: {
      /* The cost is the second non-empty `$` token, as bcrypt's own parser reads it. */
      femu_slice_t tokens[2];
      uint32_t cost;
      size_t count = 0U, start = 0U;
      if (hash.len > 0U && !femu_utf8_validate(hash.ptr, hash.len)) return false;
      for (size_t i = 0U; i <= hash.len && count < 2U; i++) {
        if (i < hash.len && hash.ptr[i] != '$') continue;
        if (i > start) tokens[count++] = femu_slice_from_bytes(hash.ptr + start, i - start);
        start = i + 1U;
      }
      return count == 2U && pw_parse_u32(tokens[1], &cost) && cost <= FEMU_PWHASH_MAX_BCRYPT_COST;
    }
    case FEMU_PWHASH_ARGON2:
      return spec->memory_kib >= 1U && spec->memory_kib <= FEMU_PWHASH_MAX_ARGON2_MEMORY_KIB && spec->iterations >= 1U &&
             spec->iterations <= FEMU_PWHASH_MAX_ARGON2_ITERATIONS && spec->parallelism >= 1U &&
             spec->parallelism <= FEMU_PWHASH_MAX_ARGON2_PARALLELISM && spec->hash_len >= 1U &&
             spec->hash_len <= FEMU_PWHASH_MAX_ARGON2_HASH_LEN;
    default: return false;
  }
}

/* The hash `spec` derives (`derive`) into fresh memory of `*out_len` bytes; NULL when the spec cannot derive one. */
static uint8_t *pw_derive(const femu_pwhash_spec_t *spec, femu_slice_t password, femu_slice_t salt, size_t stored_len,
                          size_t *out_len) {
  uint8_t x[FEMU_PWHASH_MAX_DIGEST_BYTES];
  uint8_t *out = NULL;
  memset(x, 0, sizeof(x));
  switch (spec->algorithm) {
    case FEMU_PWHASH_MD5: {
      /* md5(salt || password), then `rounds` times md5(x || password); the stored hash is the lowercase hex. */
      size_t joined_len = 0U;
      uint8_t *joined = pw_concat(salt, password, &joined_len);
      uint8_t *chained = pw_concat(femu_slice_from_bytes(x, FEMU_MD5_DIGEST_BYTES), password, &joined_len);
      out = (uint8_t *)malloc(2U * FEMU_MD5_DIGEST_BYTES);
      if (joined != NULL && chained != NULL && out != NULL) {
        femu_md5(femu_slice_from_bytes(joined, salt.len + password.len), x);
        for (uint32_t i = 0U; i < spec->rounds; i++) {
          memcpy(chained, x, FEMU_MD5_DIGEST_BYTES);
          femu_md5(femu_slice_from_bytes(chained, FEMU_MD5_DIGEST_BYTES + password.len), x);
        }
        pw_lower_hex(x, FEMU_MD5_DIGEST_BYTES, out);
        *out_len = 2U * FEMU_MD5_DIGEST_BYTES;
      } else {
        free(out);
        out = NULL;
      }
      pw_free_wiped(joined, joined != NULL ? salt.len + password.len : 0U);
      pw_free_wiped(chained, chained != NULL ? FEMU_MD5_DIGEST_BYTES + password.len : 0U);
      break;
    }
    case FEMU_PWHASH_SHA:
    case FEMU_PWHASH_HMAC: {
      size_t joined_len = 0U;
      size_t dlen = femu_pwhash_digest_len(spec->family);
      uint8_t *joined = spec->salt_first ? pw_concat(salt, password, &joined_len) : pw_concat(password, salt, &joined_len);
      out = (uint8_t *)malloc(dlen);
      bool ok = joined != NULL && out != NULL;
      if (ok && spec->algorithm == FEMU_PWHASH_SHA) {
        pw_digest(spec->family, femu_slice_from_bytes(joined, joined_len), x);
        for (uint32_t i = 1U; i < spec->rounds; i++) pw_digest(spec->family, femu_slice_from_bytes(x, dlen), x);
      } else if (ok) {
        ok = femu_pwhash_hmac(spec->family, spec->key, femu_slice_from_bytes(joined, joined_len), x);
      }
      if (ok) {
        memcpy(out, x, dlen);
        *out_len = dlen;
      } else {
        free(out);
        out = NULL;
      }
      pw_free_wiped(joined, joined_len);
      break;
    }
    case FEMU_PWHASH_PBKDF:
      if (spec->family != FEMU_PWHASH_FAMILY_SHA1 && spec->family != FEMU_PWHASH_FAMILY_SHA256) return NULL;
      out = (uint8_t *)malloc(stored_len);
      if (out != NULL && !femu_pwhash_pbkdf2(spec->family, password, salt, spec->rounds, out, stored_len)) {
        free(out);
        out = NULL;
      }
      *out_len = stored_len;
      break;
    case FEMU_PWHASH_FIREBASE_SCRYPT: {
      /* AES-256-CTR, keyed by the first half of scrypt(password, salt || separator), over the signer key. */
      uint8_t derived[64];
      size_t salted_len = 0U;
      uint8_t *salted = pw_concat(salt, spec->separator, &salted_len);
      out = (uint8_t *)malloc(spec->key.len + 1U);
      if (salted != NULL && out != NULL &&
          femu_pwhash_scrypt(password, femu_slice_from_bytes(salted, salted_len), spec->memory_cost, spec->rounds, 1U, derived,
                             sizeof(derived))) {
        if (spec->key.len > 0U) memcpy(out, spec->key.ptr, spec->key.len);
        femu_pwhash_aes256_ctr_zero_iv(derived, out, spec->key.len);
        *out_len = spec->key.len;
      } else {
        free(out);
        out = NULL;
      }
      pw_free_wiped(salted, salted_len);
      pw_wipe(derived, sizeof(derived));
      break;
    }
    case FEMU_PWHASH_STANDARD_SCRYPT:
      out = (uint8_t *)malloc((size_t)spec->dk_len + 1U);
      if (out != NULL && !femu_pwhash_scrypt(password, salt, spec->log_n, spec->block_size, spec->parallelization, out, spec->dk_len)) {
        free(out);
        out = NULL;
      }
      *out_len = spec->dk_len;
      break;
    case FEMU_PWHASH_ARGON2:
      /* The reference's Argon2 takes at most 32 bytes of associated data. */
      if (spec->associated_data.len > 32U) return NULL;
      out = (uint8_t *)malloc((size_t)spec->hash_len + 1U);
      if (out != NULL && !femu_pwhash_argon2(spec->variant, spec->version, spec->iterations, spec->memory_kib, spec->parallelism,
                                             password, salt, femu_slice_from_bytes(NULL, 0U), spec->associated_data, out,
                                             spec->hash_len)) {
        free(out);
        out = NULL;
      }
      *out_len = spec->hash_len;
      break;
    default: break;
  }
  pw_wipe(x, sizeof(x));
  return out;
}

bool femu_pwhash_verify(const femu_pwhash_spec_t *spec, femu_slice_t password, femu_slice_t salt, femu_slice_t hash) {
  if (hash.len == 0U) return false;
  if (spec->algorithm == FEMU_PWHASH_BCRYPT) return femu_pwhash_bcrypt_verify(password, hash);
  size_t derived_len = 0U;
  uint8_t *derived = pw_derive(spec, password, salt, hash.len, &derived_len);
  if (derived == NULL) return false;
  bool equal = derived_len == hash.len && femu_ct_slice_eq(femu_slice_from_bytes(derived, derived_len), hash);
  pw_free_wiped(derived, derived_len);
  return equal;
}
