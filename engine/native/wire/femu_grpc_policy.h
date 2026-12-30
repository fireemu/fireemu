#ifndef FEMU_GRPC_POLICY_H
#define FEMU_GRPC_POLICY_H
#include <stdint.h>
#include <stdbool.h>
#include "pal.h"

#define FEMU_ENCODING_MISSING 0U
#define FEMU_ENCODING_IDENTITY 1U
#define FEMU_ENCODING_GZIP 2U
#define FEMU_ENCODING_UNKNOWN 3U

static inline uint8_t grpc_encoding_kind(bool present, bool identity, bool gzip)
  _ensures(return == (!present ? 0 : (identity ? 1 : (gzip ? 2 : 3))))
{
  if (!present) return FEMU_ENCODING_MISSING;
  if (identity) return FEMU_ENCODING_IDENTITY;
  if (gzip) return FEMU_ENCODING_GZIP;
  return FEMU_ENCODING_UNKNOWN;
}

/* A repeated field reads as a comma-separated list (RFC 9110 section 5.3), and no such codec exists.
 * 0 usable, 1 repeated, 2 not the name of a codec. */
static inline uint8_t grpc_encoding_refusal(uint64_t count, bool valid)
  _ensures(return == (count > 1 ? 1 : (valid ? 0 : 2)))
{
  if (count > 1U) return 1U;
  return valid ? 0U : 2U;
}

/* Output exhaustion takes precedence even when the trailer is invalid. */
static inline uint8_t grpc_inflate_result(uint64_t written, uint32_t limit, bool ended, uint32_t remaining)
  _ensures(return == (written > limit ? 8 : (ended && remaining == 0 ? 0 : 13)))
{
  if (written > limit) return 8U;
  if (ended && remaining == 0U) return 0U;
  return 13U;
}

/* A compressed flag without an encoding other than identity stays with the plain frame reader, which refuses it. */
static inline bool grpc_encoded_frame(uint64_t length, uint8_t flag, uint8_t encoding)
  _ensures(return == (length >= 5 && flag == 1 && encoding == 2))
{
  return length >= 5U && flag == 1U && encoding == FEMU_ENCODING_GZIP;
}

static inline uint32_t grpc_decode_status(bool large, bool oom, bool encoding, bool wire_limit)
  _ensures(return == ((large || oom) ? 8 : (encoding ? 12 : (wire_limit ? 3 : 13))))
{
  if (large || oom) return 8U;
  if (encoding) return 12U;
  if (wire_limit) return 3U;
  return 13U;
}

/* 0 malformed frame, 1 decompression limit, 2 wire limit, 3 missing encoding, 4 out of memory, 5 unsupported encoding. */
static inline uint8_t grpc_error_detail(uint32_t code, bool oom, bool missing)
  _ensures(return <= 5)
  _ensures(return == (code == 8 ? (oom ? 4 : 1) : (code == 12 ? 5 : (code == 3 ? 2 : (missing ? 3 : 0)))))
{
  if (code == 8U) return oom ? 4U : 1U;
  if (code == 12U) return 5U;
  if (code == 3U) return 2U;
  return missing ? 3U : 0U;
}

/* A full output buffer needs more room. zlib reports it as Z_BUF_ERROR (-5) and zlib-ng may report Z_OK (0). */
static inline bool grpc_inflate_more(int rc, uint32_t room)
  _ensures(return == ((rc == -5 || rc == 0) && room == 0))
{
  return (rc == -5 || rc == 0) && room == 0U;
}
#endif
