#ifndef FEMU_CLI_ORACLE_SCAN_H
#define FEMU_CLI_ORACLE_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Seconds from an oracle script are multiplied by 1000. Check the range before multiplying. */
static inline bool diff_sec_fits_ms(int64_t sec)
  _ensures(return == (sec >= -9223372036854775 && sec <= 9223372036854775))
{
  return sec >= INT64_MIN / 1000LL && sec <= INT64_MAX / 1000LL;
}

/* Keep embedded line endings and replace exactly the trailing CR/LF run. */
static inline size_t cli_trim_line(_array char *line, size_t len)
  _requires(len <= line._length)
  _ensures(line._length == _old(line._length) && return <= len)
  _ensures(return > 0 ==> line[return - 1] != 10 && line[return - 1] != 13)
  _ensures(_forall(size_t k, (return <= k && k < len) ==> line[k] == 0 && (_old(line[k]) == 13 || _old(line[k]) == 10)))
  _ensures(_forall(size_t k, (k < return || (len <= k && k < line._length)) ==> line[k] == _old(line[k])))
{
  size_t end = len;
  while (end > 0U)
    _invariant(end <= len && len <= line._length && line._length == _old(line._length))
    _invariant(_forall(size_t k, (end <= k && k < len) ==> line[k] == 0 && (_old(line[k]) == 13 || _old(line[k]) == 10)))
    _invariant(_forall(size_t k, (k < end || (len <= k && k < line._length)) ==> line[k] == _old(line[k])))
    _decreases(end)
  {
    char c = line[end - 1U];
    if (c != '\r' && c != '\n') return end;
    end--;
    line[end] = 0;
  }
  return end;
}

/* Locate one complete field without reading beyond the line or losing empty trailing fields. */
static inline size_t cli_field_end(_array const char *line, size_t len, size_t start)
  _requires(start <= len && len <= line._length)
  _ensures(start <= return && return <= len)
  _ensures(return < len ==> line[return] == 9)
  _ensures(_forall(size_t k, (start <= k && k < return) ==> line[k] != 9))
{
  size_t at = start;
  while (at < len)
    _invariant(start <= at && at <= len && len <= line._length)
    _invariant(_forall(size_t k, (start <= k && k < at) ==> line[k] != 9))
    _decreases(len - at)
  {
    if (line[at] == '\t') return at;
    at++;
  }
  return at;
}

static inline uint64_t cli_bench_iterations(uint64_t iters, uint64_t divisor, uint64_t fallback)
  _requires(divisor > 0 && fallback > 0)
  _ensures(return == (iters / divisor == 0 ? fallback : iters / divisor))
  _ensures(return > 0)
{
  uint64_t scaled = iters / divisor;
  return scaled ? scaled : fallback;
}

#endif
