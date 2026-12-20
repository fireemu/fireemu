#ifndef FEMU_PIPELINE_GRPC_DECISIONS_H
#define FEMU_PIPELINE_GRPC_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The gRPC cursor is 32 bits. The request decoder already limits message nesting to 100. */
static inline bool femu_pg_message(uint32_t depth, uint64_t bytes)
  _ensures(return == (depth <= 100 && bytes <= 4294967295))
{
  return depth <= 100U && bytes <= UINT32_MAX;
}

/* Repeated elements have tag 1, map entries also have tag 2, and calls also have tag 3. */
static inline uint32_t femu_pg_subfield(uint32_t number, uint8_t wire, uint32_t highest)
  _ensures(return == (wire == 2 && number > 0 && number <= highest ? number : 0))
{
  return wire == 2U && number && number <= highest ? number : 0U;
}

/* The order decoder checks the spelling of a direction string. Other strings use the literal decoder. */
static inline bool fs_pg_supported_value(uint32_t number, uint8_t wire, uint32_t depth, bool sort)
  _ensures(return == ((number == 2 && wire == 0) ||
                      (wire == 2 && (number == 5 || number == 6 || number == 19 || (number == 17 && sort && depth == 1)))))
{
  if (number == 2U) return wire == 0U;
  if (wire != 2U) return false;
  if (number == 17U) return sort && depth == 1U;
  return number == 5U || number == 6U || number == 19U;
}

/* A variable, array, function, pipeline or generic literal must be the only value. Zero rejects, one decodes a literal. */
static inline uint32_t femu_pg_extended_value(uint32_t number, uint8_t wire, bool found, bool last)
  _ensures(return == (found || !last ? 0 : wire == 2 && (number == 9 || number == 20 || number == 21 || number == 22) ? number : 1))
{
  if (found || !last) return 0U;
  if (wire != 2U) return 1U;
  if (number == 22U || number == 9U || number == 20U || number == 21U) return number;
  return 1U;
}

/* Integer, string, unescaped field, reference, escaped field. Zero rejects an unknown tag. */
static inline uint32_t femu_pg_atom_kind(uint32_t number, bool plain)
  _ensures(return == (number == 2 ? 1 : number == 17 ? 2 : number == 19 && plain ? 3 : number == 5 ? 4 : number == 19 ? 5 : 0))
{
  if (number == 2U) return 1U;
  if (number == 17U) return 2U;
  if (number == 19U && plain) return 3U;
  if (number == 5U) return 4U;
  return number == 19U ? 5U : 0U;
}

/* snprintf reports the length before truncation. Leave space for the terminating zero. */
static inline uint32_t femu_pg_integer_size(int32_t written)
  _ensures((written <= 0 || written >= 64) ==> return == 0)
  _ensures((0 < written && written < 64) ==> (_specint)return == (_specint)written)
  _ensures(return < 64)
{
  return written > 0 && written < 64 ? (uint32_t)written : 0U;
}

static inline bool femu_pg_stream_done(bool emitted, size_t index, size_t count)
  _ensures(return == (emitted && index == count))
{
  return emitted && index == count;
}

/* The five-byte gRPC frame prefix does not count toward the 32-bit payload length. */
static inline bool femu_pg_frame_fits(bool ready, uint64_t bytes)
  _ensures(return == (ready && bytes >= 5 && bytes - 5 <= 4294967295))
{
  return ready && bytes >= 5U && bytes - 5U <= UINT32_MAX;
}

/* Every array in the recorded wide select must have the expected arity before indexing. */
static inline bool femu_pg_exact_array(bool present, bool array, size_t count, size_t arity)
  _ensures(return == (present && array && count == arity))
{
  return present && array && count == arity;
}

static inline bool femu_pg_recorded_entry(bool object, size_t count, bool string, bool same)
  _ensures(return == (object && count == 1 && string && same))
{
  return object && count == 1U && string && same;
}

/* Tag 9 is a varint. The database, pipeline and three consistency selectors are length-delimited. */
static inline uint32_t femu_pg_request_field(uint32_t number, uint8_t wire)
  _ensures(return == (wire == 0 && number == 9 ? 9 : wire == 2 && (number == 1 || number == 2 || (5 <= number && number <= 7)) ? number : 0))
{
  if (wire == 2U && (number == 1U || number == 2U || (number >= 5U && number <= 7U))) return number;
  return wire == 0U && number == 9U ? 9U : 0U;
}

/* Missing selector, read time in the emulator, and the unrecorded strict read time refusal. */
static inline uint32_t femu_pg_commit_error(bool commit, bool latest, bool read_time, bool strict)
  _ensures(return == (!commit ? 0 : latest ? 1 : read_time ? (strict ? 3 : 2) : 0))
{
  if (!commit) return 0U;
  if (latest) return 1U;
  if (read_time) return strict ? 3U : 2U;
  return 0U;
}

static inline bool femu_pg_empty_result(uint16_t status, uint64_t bytes)
  _ensures(return == (bytes == 0 && (status == 400 || status == 501)))
{
  return !bytes && (status == 400U || status == 501U);
}

/* Include the terminator and optional refusal suffix. Zero reports an unrepresentable allocation. */
static inline uint64_t femu_pg_text_size(uint64_t bytes, uint64_t extra, uint64_t limit)
  _ensures(return <= limit)
  _ensures((return == 0) == (extra >= limit || bytes >= limit - extra))
  _ensures(return != 0 ==> (_specint)return == (_specint)bytes + (_specint)extra + 1)
{
  if (extra >= limit || bytes >= limit - extra) return 0U;
  return bytes + extra + 1U;
}

/* Service admission errors carry their own code and override this translation of REST diagnostics. */
static inline uint32_t femu_pg_status(uint16_t status, bool unrecorded_width)
  _ensures(return == (unrecorded_width || status == 501 ? 12 : status == 400 ? 3 : status == 401 ? 16 :
                      status == 403 ? 7 : status == 404 ? 5 : status == 409 ? 10 : status == 429 ? 8 : 13))
{
  if (unrecorded_width || status == 501U) return 12U;
  if (status == 400U) return 3U;
  if (status == 401U) return 16U;
  if (status == 403U) return 7U;
  if (status == 404U) return 5U;
  if (status == 409U) return 10U;
  return status == 429U ? 8U : 13U;
}

#endif
