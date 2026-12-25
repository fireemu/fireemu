#ifndef FEMU_CLI_IO_POLICY_H
#define FEMU_CLI_IO_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline bool cli_resume_private(bool regular, bool owned, uint64_t links, uint32_t permissions)
  _ensures(return == (regular && owned && links == 1 && permissions == 0))
{
  return regular && owned && links == 1U && permissions == 0U;
}

/* The oracle uses binary64 bits for numbers. Only the sign of zero is discarded. */
static inline uint64_t cli_json_summary_bits(uint64_t bits)
  _ensures((return == 0) == (bits == 0 || bits == 9223372036854775808))
  _ensures(bits != 9223372036854775808 ==> return == bits)
{
  return bits == 0x8000000000000000ULL ? 0ULL : bits;
}

/* Monotonic timestamps and elapsed times both use unsigned arithmetic modulo 2^64. */
static inline uint64_t cli_clock_ns(uint64_t sec, uint64_t nsec)
  _ensures((_specint)return == ((_specint)sec * 1000000000 + (_specint)nsec) % 18446744073709551616)
{
  return sec * 1000000000ULL + nsec;
}

/* Reserve space for the bounded source, its path and the fixed diagnostic text. A caller can always fall back to its fixed buffer. */
static inline bool cli_reason_capacity(size_t source, size_t path, size_t reserve, size_t limit, _out size_t *cap)
  _requires(reserve <= limit)
  _ensures(return == ((_specint)source + (_specint)path + (_specint)reserve <= (_specint)limit))
  _ensures((_specint)*cap == (return ? (_specint)source + (_specint)path + (_specint)reserve : (_specint)reserve))
  _ensures(reserve <= *cap && *cap <= limit)
{
  if (source > limit - reserve || path > limit - reserve - source) {
    *cap = reserve;
    return false;
  }
  *cap = reserve + source + path;
  return true;
}

static inline size_t cli_first_nul(_array const char *buf, size_t len)
  _requires(len <= buf._length)
  _ensures(return <= len)
  _ensures(return < len ==> buf[return] == 0)
  _ensures(_forall(size_t k, k < return ==> buf[k] != 0))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= buf._length)
    _invariant(_forall(size_t k, k < i ==> buf[k] != 0))
    _decreases(len - i)
  {
    if (!buf[i]) return i;
    i++;
  }
  return i;
}

#define CLI_READ_OK 0U
#define CLI_READ_OOM 1U
#define CLI_READ_ERROR 2U
#define CLI_READ_LARGE 3U
#define CLI_READ_NUL 4U

/* An allocation or stream error takes precedence over errors in the partial bytes. */
static inline uint32_t cli_config_read_problem(bool allocated, bool stream_error, size_t count, size_t max, bool embedded_nul)
  _ensures(return == (!allocated ? 1 : stream_error ? 2 : count > max ? 3 : embedded_nul ? 4 : 0))
  _ensures((return == 0) == (allocated && !stream_error && count <= max && !embedded_nul))
{
  if (!allocated) return CLI_READ_OOM;
  if (stream_error) return CLI_READ_ERROR;
  if (count > max) return CLI_READ_LARGE;
  return embedded_nul ? CLI_READ_NUL : CLI_READ_OK;
}

/* A canonical configuration identifies itself. Only a successfully read, unversioned document needs Firebase key validation. */
#define CLI_DOCUMENT_INVALID 0U
#define CLI_DOCUMENT_CANONICAL 1U
#define CLI_DOCUMENT_FIREBASE 2U

static inline uint32_t cli_document_kind(bool loaded, bool schema_version)
  _ensures(return == (!loaded ? 0 : schema_version ? 1 : 2))
  _ensures((return == 2) == (loaded && !schema_version))
{
  if (!loaded) return CLI_DOCUMENT_INVALID;
  return schema_version ? CLI_DOCUMENT_CANONICAL : CLI_DOCUMENT_FIREBASE;
}

#endif
