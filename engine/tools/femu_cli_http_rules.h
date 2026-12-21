#ifndef FEMU_CLI_HTTP_RULES_H
#define FEMU_CLI_HTTP_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"

#define FEMU_CLI_CRLF(t, i, n, block) (i + 2 <= (n) && (t)[i] == 13 && (t)[i + 1] == 10 && (!(block) || (i + 4 <= (n) && (t)[i + 2] == 13 && (t)[i + 3] == 10)))

/* A NUL terminates the search even when more bytes were received. A block ends with two consecutive CRLFs. */
static inline size_t femu_cli_http_separator(_array const uint8_t *text, size_t start, size_t n, bool block)
  _requires(start <= n && n <= text._length)
  _ensures(start <= return && return <= n)
  _ensures(return == n || text[return] == 0 || FEMU_CLI_CRLF(text, return, n, block))
  _ensures(_forall(size_t j, start <= j && j < return ==> text[j] != 0 && !FEMU_CLI_CRLF(text, j, n, block)))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= text._length)
    _invariant(_forall(size_t j, start <= j && j < i ==> text[j] != 0 && !FEMU_CLI_CRLF(text, j, n, block)))
    _decreases(n - i)
  {
    if (text[i] == 0U) return i;
    if (n - i >= 2U && text[i] == '\r' && text[i + 1U] == '\n') {
      if (!block || (n - i >= 4U && text[i + 2U] == '\r' && text[i + 3U] == '\n')) return i;
    }
    i++;
  }
  return n;
}

#define FEMU_CLI_HTTP_LETTER(c, lower) ((c) == (lower) || (c) == (lower) - 32)
#define FEMU_CLI_CHUNKED(t, j) (FEMU_CLI_HTTP_LETTER((t)[j], 99) && FEMU_CLI_HTTP_LETTER((t)[j + 1], 104) && FEMU_CLI_HTTP_LETTER((t)[j + 2], 117) && FEMU_CLI_HTTP_LETTER((t)[j + 3], 110) && FEMU_CLI_HTTP_LETTER((t)[j + 4], 107) && FEMU_CLI_HTTP_LETTER((t)[j + 5], 101) && FEMU_CLI_HTTP_LETTER((t)[j + 6], 100))

/* Preserve the client's case-insensitive substring search within the Transfer-Encoding value. */
static inline bool femu_cli_chunked_token(_array const uint8_t *text, size_t start, size_t n)
  _requires(start <= n && n <= text._length)
  _ensures(return == _exists(size_t j, start <= j && j + 7 <= n && FEMU_CLI_CHUNKED(text, j)))
{
  size_t i = start;
  while (n - i >= 7U)
    _invariant(start <= i && i <= n && n <= text._length)
    _invariant(_forall(size_t j, start <= j && j < i ==> j + 7 <= n && !FEMU_CLI_CHUNKED(text, j)))
    _decreases(n - i)
  {
    if (femu_svc_lower(text[i]) == 'c' && femu_svc_lower(text[i + 1U]) == 'h' &&
        femu_svc_lower(text[i + 2U]) == 'u' && femu_svc_lower(text[i + 3U]) == 'n' &&
        femu_svc_lower(text[i + 4U]) == 'k' && femu_svc_lower(text[i + 5U]) == 'e' &&
        femu_svc_lower(text[i + 6U]) == 'd') return true;
    i++;
  }
  return false;
}

#endif
