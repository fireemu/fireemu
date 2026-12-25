#ifndef FEMU_AUTH_SAML_CRYPTO_RULES_H
#define FEMU_AUTH_SAML_CRYPTO_RULES_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "pal.h"

static inline bool saml_der_fits(size_t available, size_t header, size_t content)
  _ensures(return == (header >= 2 && header <= 6 && (_specint)header + content <= available))
{
  return header >= 2U && header <= 6U && header <= available && content <= available - header;
}

static inline bool saml_hash_supported(uint32_t bits)
  _ensures(return == (bits == 160 || bits == 256 || bits == 384 || bits == 512))
{
  return bits == 160U || bits == 256U || bits == 384U || bits == 512U;
}

static inline bool saml_positive_integer(uint8_t first, uint8_t second, size_t len)
  _ensures(return == (len > 0 && first < 128 && (first > 0 || (len > 1 && second >= 128))))
{
  return len > 0U && first < 128U && (first > 0U || (len > 1U && second >= 128U));
}

/* Final arc of id-sha256, id-sha384 or id-sha512. SHA-1 uses a separate DigestInfo. */
static inline uint8_t saml_sha2_arc(uint32_t bits)
  _ensures(return <= 3)
  _ensures((return == 1) == (bits == 256))
  _ensures((return == 2) == (bits == 384))
  _ensures((return == 3) == (bits == 512))
  _ensures((return == 0) == (bits != 256 && bits != 384 && bits != 512))
{
  if (bits == 256U) return 1U;
  if (bits == 384U) return 2U;
  if (bits == 512U) return 3U;
  return 0U;
}

/* PEM whitespace is discarded before decoding. */
static inline bool saml_pem_space(uint8_t byte)
  _ensures(return == (byte == 32 || (byte >= 9 && byte <= 13)))
{
  return byte == 32U || (byte >= 9U && byte <= 13U);
}

#endif
