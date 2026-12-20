#ifndef FEMU_CLI_ORACLE_HEX_H
#define FEMU_CLI_ORACLE_HEX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define CLI_HEX_DIGIT(c) ((c >= 48 && c <= 57) ? c - 48 : (c >= 97 && c <= 102) ? c - 87 : (c >= 65 && c <= 70) ? c - 55 : -1)
#define CLI_HEX_VALID(hi, lo) (CLI_HEX_DIGIT(hi) >= 0 && CLI_HEX_DIGIT(lo) >= 0)
#define CLI_HEX_BYTE(hi, lo) (CLI_HEX_DIGIT(hi) * 16 + CLI_HEX_DIGIT(lo))

static inline int hex_nibble(char c)
  _ensures(return == CLI_HEX_DIGIT(c))
  _ensures(return >= -1 && return <= 15)
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static inline int cli_hex_pair(char high, char low)
  _ensures(return == (CLI_HEX_VALID(high, low) ? CLI_HEX_BYTE(high, low) : -1))
  _ensures(return >= -1 && return <= 255)
{
  int hi = hex_nibble(high);
  int lo = hex_nibble(low);
  if (hi < 0 || lo < 0) return -1;
  return hi * 16 + lo;
}

/* A malformed pair stops decoding before its output byte. Earlier pairs remain written, but the length is published only on success. */
#define CLI_PAIRS_VALID(text, n) _forall(size_t k, k < n ==> CLI_HEX_VALID(text[2 * k], text[2 * k + 1]))
#define CLI_PAIRS_WRITTEN(text, bytes, n) _forall(size_t k, k < n ==> bytes[k] == CLI_HEX_BYTE(text[2 * k], text[2 * k + 1]))
#define CLI_PAIRS_TAIL(bytes, n) _forall(size_t k, (n <= k && k < bytes._length) ==> bytes[k] == _old(bytes[k]))

static inline bool decode_hex(_array const char *hex, size_t hex_len, _array uint8_t *out, size_t max_out, size_t *out_len)
  _requires(hex_len <= hex._length && max_out <= out._length)
  _ensures(return == (hex_len % 2 == 0 && hex_len / 2 <= max_out && CLI_PAIRS_VALID(hex, hex_len / 2)))
  _ensures(return ==> *out_len == hex_len / 2 && CLI_PAIRS_WRITTEN(hex, out, hex_len / 2))
  _ensures(!return ==> *out_len == _old(*out_len))
  _ensures(out._length == _old(out._length))
  _ensures(CLI_PAIRS_TAIL(out, hex_len / 2))
  _ensures((hex_len % 2 != 0 || hex_len / 2 > max_out) ==> CLI_PAIRS_TAIL(out, 0))
{
  if (hex_len % 2U != 0U || hex_len / 2U > max_out) return false;
  size_t n = hex_len / 2U;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n == hex_len / 2 && hex_len % 2 == 0 && hex_len <= hex._length)
    _invariant(n <= max_out && max_out <= out._length && out._length == _old(out._length))
    _invariant(*out_len == _old(*out_len))
    _invariant(CLI_PAIRS_VALID(hex, i))
    _invariant(CLI_PAIRS_WRITTEN(hex, out, i))
    _invariant(CLI_PAIRS_TAIL(out, i))
    _decreases(n - i)
  {
    int byte = cli_hex_pair(hex[2U * i], hex[2U * i + 1U]);
    if (byte < 0) return false;
    out[i] = (uint8_t)byte;
    i++;
  }
  *out_len = n;
  return true;
}

static inline int cli_hex_print_digit(uint8_t byte, bool high)
  _ensures(return == ((high ? byte / 16 : byte % 16) < 10 ?
                      (high ? byte / 16 : byte % 16) + 48 : (high ? byte / 16 : byte % 16) + 87))
{
  int digit = high ? byte / 16 : byte % 16;
  return digit < 10 ? '0' + digit : 'a' + digit - 10;
}

#endif
