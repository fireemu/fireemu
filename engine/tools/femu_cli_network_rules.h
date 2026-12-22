#ifndef FEMU_CLI_NETWORK_RULES_H
#define FEMU_CLI_NETWORK_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Doctor requires an exact address size. Hub also accepts a longer buffer with the matching prefix. */
enum { FEMU_CLI_NO_ADDRESS, FEMU_CLI_IPV4, FEMU_CLI_IPV6 };
static inline uint32_t femu_cli_address_shape(bool v4, bool v6, size_t len, size_t ipv4_size, size_t ipv6_size, bool exact)
  _ensures(return == (v4 && (len == ipv4_size || (!exact && len > ipv4_size)) ? 1 :
                      v6 && (len == ipv6_size || (!exact && len > ipv6_size)) ? 2 : 0))
{
  if (v4 && len >= ipv4_size && (!exact || len == ipv4_size)) return FEMU_CLI_IPV4;
  if (v6 && len >= ipv6_size && (!exact || len == ipv6_size)) return FEMU_CLI_IPV6;
  return FEMU_CLI_NO_ADDRESS;
}

/* In host byte order the loopback prefix covers the entire 127/8 block. */
static inline bool femu_cli_ipv4_loopback(uint32_t address)
  _ensures(return == (address >= 2130706432 && address < 2147483648))
{
  return address / 16777216U == 127U;
}

enum { FEMU_CLI_POLL_AGAIN, FEMU_CLI_READY, FEMU_CLI_POLL_ERROR };
static inline uint32_t femu_cli_poll_result(int32_t result, bool interrupted)
  _ensures(return == (result > 0 ? 1 : result < 0 && !interrupted ? 2 : 0))
{
  if (result > 0) return FEMU_CLI_READY;
  if (result < 0 && !interrupted) return FEMU_CLI_POLL_ERROR;
  return FEMU_CLI_POLL_AGAIN;
}

enum { FEMU_CLI_CONNECTED, FEMU_CLI_CONNECT_WAIT, FEMU_CLI_CONNECT_ERROR };
static inline uint32_t femu_cli_connect_result(int32_t result, bool in_progress)
  _ensures(return == (result == 0 ? 0 : in_progress ? 1 : 2))
{
  if (result == 0) return FEMU_CLI_CONNECTED;
  return in_progress ? FEMU_CLI_CONNECT_WAIT : FEMU_CLI_CONNECT_ERROR;
}

enum { FEMU_CLI_PAYLOAD, FEMU_CLI_READ_AGAIN, FEMU_CLI_EOF, FEMU_CLI_READ_ERROR };
static inline uint32_t femu_cli_read_result(int64_t count, bool retryable)
  _ensures(return == (count > 0 ? 0 : count == 0 ? 2 : retryable ? 1 : 3))
{
  if (count < 0) return retryable ? FEMU_CLI_READ_AGAIN : FEMU_CLI_READ_ERROR;
  return count == 0 ? FEMU_CLI_EOF : FEMU_CLI_PAYLOAD;
}

/* The supported locator origins are exactly the three names understood by the CLI. */
enum { FEMU_CLI_REMOTE, FEMU_CLI_LOCAL_NAME, FEMU_CLI_LOCAL_V4, FEMU_CLI_LOCAL_V6 };
static inline uint32_t femu_cli_origin_kind(bool localhost, bool numeric_v4, bool bracketed_v6)
  _ensures(return == (localhost ? 1 : numeric_v4 ? 2 : bracketed_v6 ? 3 : 0))
{
  if (localhost) return FEMU_CLI_LOCAL_NAME;
  if (numeric_v4) return FEMU_CLI_LOCAL_V4;
  return bracketed_v6 ? FEMU_CLI_LOCAL_V6 : FEMU_CLI_REMOTE;
}

/* Skip complete leading "./" pairs, preserving a trailing dot or a bare slash. */
static inline size_t femu_cli_skip_current(_array const uint8_t *text, size_t n)
  _requires(n <= text._length)
  _ensures(return <= n && return % 2 == 0)
  _ensures(_forall(size_t j, j < return ==> text[j] == (j % 2 == 0 ? 46 : 47)))
  _ensures(n - return < 2 || text[return] != 46 || text[return + 1] != 47)
{
  size_t i = 0U;
  while (n - i >= 2U)
    _invariant(i <= n && n <= text._length && i % 2 == 0)
    _invariant(_forall(size_t j, j < i ==> text[j] == (j % 2 == 0 ? 46 : 47)))
    _decreases(n - i)
  {
    if (text[i] != 46U || text[i + 1U] != 47U) return i;
    i += 2U;
  }
  return i;
}

/* The first CRLF pair that starts the separator must leave four bytes inside the received buffer. */
static inline bool femu_cli_body_extent(bool found, size_t offset, size_t length, _out size_t *bytes)
  _ensures(return == (found && (_specint)offset + 4 <= (_specint)length))
  _ensures(return ==> (_specint)*bytes + (_specint)offset + 4 == (_specint)length)
  _ensures(!return ==> *bytes == 0)
{
  *bytes = 0U;
  if (!found || offset > length || length - offset < 4U) return false;
  *bytes = length - offset - 4U;
  return true;
}

#endif
