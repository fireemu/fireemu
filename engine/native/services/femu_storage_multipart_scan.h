#ifndef FEMU_STORAGE_MULTIPART_SCAN_H
#define FEMU_STORAGE_MULTIPART_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The decisions of finding a multipart delimiter line (`find_delimiter` in the reference's `storage.rs`), shared by the
 * Storage upload (femu_storage.c) and the POST form (femu_storage_form.c). */

#define FEMU_MP_LINE_BREAK(c) (c == 13 || c == 10)
#define FEMU_MP_BLANK(c) (c == 32 || c == 9)

/* A delimiter starts at `pos`: at the start of the body or of a line, the `dlen` bytes of `delim`. */
static inline bool femu_storage_delim_candidate(_array const uint8_t *body, size_t len, size_t pos,
                                                _array const uint8_t *delim, size_t dlen)
  _requires(len <= body._length && dlen <= delim._length && pos <= len && dlen <= len - pos)
  _ensures(return == ((pos == 0 || body[pos - 1] == 10) && _forall(size_t j, j < dlen ==> body[pos + j] == delim[j])))
{
  (void)len; /* only the contract reads it */
  if (pos != 0U && body[pos - 1U] != 10U) return false;
  size_t i = 0U;
  while (i < dlen)
    _invariant(i <= dlen && dlen <= delim._length && pos <= len && dlen <= len - pos && len <= body._length)
    _invariant(pos == 0 || body[pos - 1] == 10)
    _invariant(_forall(size_t j, j < i ==> body[pos + j] == delim[j]))
    _decreases(dlen - i)
  {
    if (body[pos + i] != delim[i]) return false;
    i++;
  }
  return true;
}

/* Past the spaces and tabs from `at`. */
static inline size_t femu_storage_mp_blank_end(_array const uint8_t *body, size_t len, size_t at)
  _requires(len <= body._length && at <= len)
  _ensures(at <= return && return <= len)
  _ensures(_forall(size_t k, (at <= k && k < return) ==> FEMU_MP_BLANK(body[k])))
  _ensures(return < len ==> !FEMU_MP_BLANK(body[return]))
{
  size_t q = at;
  while (q < len)
    _invariant(at <= q && q <= len && len <= body._length)
    _invariant(_forall(size_t k, (at <= k && k < q) ==> FEMU_MP_BLANK(body[k])))
    _decreases(len - q)
  {
    if (body[q] != 32U && body[q] != 9U) return q;
    q++;
  }
  return len;
}

/* What may follow a delimiter that ends at `after`: the end, a line break, or `--`, spaces and tabs, then the end or a
 * line break (the close delimiter). */
static inline bool femu_storage_delim_tail(_array const uint8_t *body, size_t len, size_t after)
  _requires(len <= body._length && after <= len)
  _ensures((after == len || FEMU_MP_LINE_BREAK(body[after])) ==> return)
  _ensures((after < len && !FEMU_MP_LINE_BREAK(body[after]) && !(len - after >= 2 && body[after] == 45 && body[after + 1] == 45)) ==>
           !return)
  _ensures((after < len && !FEMU_MP_LINE_BREAK(body[after]) && len - after >= 2 && body[after] == 45 && body[after + 1] == 45) ==>
           _forall(size_t q, (after + 2 <= q && q <= len && _forall(size_t k, (after + 2 <= k && k < q) ==> FEMU_MP_BLANK(body[k])) &&
                              (q == len || !FEMU_MP_BLANK(body[q]))) ==>
                             return == (q == len || FEMU_MP_LINE_BREAK(body[q]))))
{
  if (after == len || body[after] == 13U || body[after] == 10U) return true;
  if (len - after < 2U || body[after] != 45U || body[after + 1U] != 45U) return false;
  size_t q = femu_storage_mp_blank_end(body, len, after + 2U);
  return q == len || body[q] == 13U || body[q] == 10U;
}

#endif
