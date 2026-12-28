/* RS256, CRC-32C and HPACK Huffman times through the public functions, so that one source measures two versions of the
 * library (make bench-wire-crypto). Each line is the best of 15 rounds in
 * nanoseconds of processor time, so that other work on the machine disturbs it less. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "femu_crypto.h"
#include "femu_wire.h"

static double now(void) {
  struct timespec t;
  clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t);
  return (double)t.tv_sec * 1e9 + (double)t.tv_nsec;
}

#define BEST(name, loops, statement) do {                                    \
    double best = 1e30;                                                      \
    for (int round = 0; round < 15; round++) {                               \
      double t = now();                                                      \
      for (int i = 0; i < (loops); i++) { statement; }                       \
      t = (now() - t) / (loops);                                             \
      if (t < best) best = t;                                                \
    }                                                                        \
    printf("%-28s %12.1f ns\n", name, best);                                 \
    fflush(stdout);                                                          \
  } while (0)

static void must(bool ok, const char *what) {
  if (!ok) {
    fprintf(stderr, "bench: %s failed\n", what);
    exit(1);
  }
}

/* Encode the characters of a bearer token with their codes from RFC 7541 Appendix B; the library has no encoder. */
static size_t huffman(const char *text, uint8_t *out) {
  static const char kChars[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-._ ";
  static const struct { uint8_t code, bits; } kCodes[] = {
      {0x00, 5}, {0x01, 5}, {0x02, 5}, {0x19, 6}, {0x1a, 6}, {0x1b, 6}, {0x1c, 6}, {0x1d, 6}, {0x1e, 6}, {0x1f, 6},
      {0x21, 6}, {0x5d, 7}, {0x5e, 7}, {0x5f, 7}, {0x60, 7}, {0x61, 7}, {0x62, 7}, {0x63, 7}, {0x64, 7}, {0x65, 7},
      {0x66, 7}, {0x67, 7}, {0x68, 7}, {0x69, 7}, {0x6a, 7}, {0x6b, 7}, {0x6c, 7}, {0x6d, 7}, {0x6e, 7}, {0x6f, 7},
      {0x70, 7}, {0x71, 7}, {0x72, 7}, {0xfc, 8}, {0x73, 7}, {0xfd, 8}, {0x03, 5}, {0x23, 6}, {0x04, 5}, {0x24, 6},
      {0x05, 5}, {0x25, 6}, {0x26, 6}, {0x27, 6}, {0x06, 5}, {0x74, 7}, {0x75, 7}, {0x28, 6}, {0x29, 6}, {0x2a, 6},
      {0x07, 5}, {0x2b, 6}, {0x76, 7}, {0x2c, 6}, {0x08, 5}, {0x09, 5}, {0x2d, 6}, {0x77, 7}, {0x78, 7}, {0x79, 7},
      {0x7a, 7}, {0x7b, 7}, {0x16, 6}, {0x17, 6}, {0x22, 6}, {0x14, 6}};
  uint64_t bits = 0U;
  unsigned held = 0U;
  size_t n = 0U;
  for (; *text != '\0'; text++) {
    const char *at = strchr(kChars, *text);
    must(at != NULL, "encoding the token");
    bits = (bits << kCodes[at - kChars].bits) | kCodes[at - kChars].code;
    held += kCodes[at - kChars].bits;
    while (held >= 8U) out[n++] = (uint8_t)(bits >> (held -= 8U));
  }
  if (held > 0U) out[n++] = (uint8_t)((bits << (8U - held)) | (0xFFU >> held));
  return n;
}

static bool keep(void *ctx, femu_slice_t name, femu_slice_t value) {
  (void)name;
  *(size_t *)ctx = value.len;
  return true;
}

int main(void) {
  static uint8_t data[65536];
  static femu_hpack_table_t table;
  femu_arena_t arena;
  must(femu_arena_init(&arena, 1U << 20), "arena");
  for (size_t i = 0U; i < sizeof(data); i++) data[i] = (uint8_t)(i * 131U + (i >> 8U));

  volatile uint32_t sink = 0U;
  BEST("crc32c 64 KiB", 100, sink ^= femu_crc32c(femu_slice_from_bytes(data, sizeof(data))));
  BEST("crc32c 100 B", 20000, sink ^= femu_crc32c(femu_slice_from_bytes(data + 1, 100U)));
  BEST("crc32c 768 B", 5000, sink ^= femu_crc32c(femu_slice_from_bytes(data, 768U)));
  BEST("crc32c 3072 B", 2000, sink ^= femu_crc32c(femu_slice_from_bytes(data, 3072U)));

  femu_rsa2048_key_t key;
  double started = now();
  must(femu_rsa2048_generate_seeded(&key, 7U), "key");
  printf("%-28s %12.1f ns (one run)\n", "rsa key generation", now() - started);
  uint8_t modulus[FEMU_RSA2048_BYTES], sig[FEMU_RSA2048_BYTES];
  femu_rsa2048_public_modulus(&key, modulus);
  femu_slice_t msg = femu_slice_from_cstr("header.payload");
  must(femu_rsa2048_sign_pkcs1_sha256(&key, msg, sig), "sign");
  BEST("rs256 verify 2048", 40,
       must(femu_rsa2048_verify_pkcs1_sha256(modulus, msg, femu_slice_from_bytes(sig, sizeof(sig))), "verify"));
  BEST("rs256 sign 2048", 4, must(femu_rsa2048_sign_pkcs1_sha256(&key, msg, sig), "sign"));

  char token[1101] = "Bearer eyJhbGciOiJSUzI1NiJ9.";
  static const char kUrl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  for (size_t i = strlen(token); i < 1100U; i++) token[i] = i == 750U ? '.' : kUrl[(i * 2654435761U >> 7U) % 64U];
  static uint8_t block[1500];
  size_t len = huffman(token, block + 16);
  must(len >= 254U, "a long token");
  size_t n = 0U; /* a literal without indexing, static name 23 (authorization), then the Huffman length */
  block[n++] = 0x0F;
  block[n++] = 23U - 15U;
  block[n++] = 0xFF;
  for (size_t rest = len - 127U; ; rest >>= 7U) {
    block[n++] = (uint8_t)((rest & 0x7FU) | (rest > 127U ? 0x80U : 0U));
    if (rest <= 127U) break;
  }
  memmove(block + n, block + 16, len);
  size_t got = 0U;
  bool rejected = false;
  BEST("hpack 1100-byte bearer", 30, {
    femu_hpack_table_init(&table, 4096U);
    must(femu_hpack_decode_fields(femu_slice_from_bytes(block, n + len), &table, &arena, false, keep, &got,
                                  &rejected) == FEMU_WIRE_OK && !rejected && got == 1100U, "hpack");
    femu_arena_reset_state(&arena);
  });
  return (int)(sink & 0U);
}
