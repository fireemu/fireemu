/* Include the implementation to exercise its internal stream without exporting test hooks. */
#include <inttypes.h>
#include <stdio.h>
#include "femu_crypto.c"

int main(void) {
  /* RFC 8439 section 2.1.1 and Appendix A.1, test vector #1. */
  uint32_t a = 0x11111111U, b = 0x01020304U, c = 0x9b8d6f43U, d = 0x01234567U;
  rsa_quarter(&a, &b, &c, &d);
  if (a != 0xea2a92f4U || b != 0xcb1cf8ceU || c != 0x4581472eU || d != 0x5881c4bbU) return 1;
  rsa_seed_stream_t stream = {0};
  uint8_t blocks[256];
  rsa_seed_block(&stream, blocks);
  for (size_t i = 0; i < 64; ++i) printf("%02x", blocks[i]);
  putchar('\n');

  /* The input consists of synthetic u64 seeds encoded as fixed-width hexadecimal words. */
  uint64_t seed;
  while (scanf("%16" SCNx64, &seed) == 1) {
    rsa_seed_init(&stream, seed);
    rsa_seed_block(&stream, blocks);
    rsa_seed_block(&stream, blocks + 64);
    stream.counter = UINT32_MAX;
    rsa_seed_block(&stream, blocks + 128);
    rsa_seed_block(&stream, blocks + 192);
    femu_rsa2048_key_t key;
    if (!femu_rsa2048_generate_seeded(&key, seed)) return 1;
    uint8_t modulus[FEMU_RSA2048_BYTES];
    femu_rsa2048_public_modulus(&key, modulus);
    femu_rsa2048_wipe(&key);
    for (size_t i = 0; i < sizeof(blocks); ++i) printf("%02x", blocks[i]);
    for (size_t i = 0; i < sizeof(modulus); ++i) printf("%02x", modulus[i]);
    putchar('\n');
  }
  return !feof(stdin) || ferror(stdin) || fflush(stdout) == EOF;
}
