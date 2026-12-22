#ifndef FEMU_STORAGE_FORM_SEPARATORS_H
#define FEMU_STORAGE_FORM_SEPARATORS_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_storage_form_scan.h"
#include "femu_storage_multipart_scan.h"

/* Keep a half-open interval. If every byte matches, both positions are the original end. */
static inline size_t form_trim_matches(_array const uint8_t *s, size_t lo, size_t hi, uint8_t ch, _out size_t *first)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= *first && *first <= return && return <= hi)
  _ensures(*first < hi ==> s[*first] != ch)
  _ensures(return > *first ==> s[return - 1] != ch)
  _ensures(_forall(size_t j, (lo <= j && j < *first) ==> s[j] == ch))
  _ensures(_forall(size_t j, (return <= j && j < hi) ==> s[j] == ch))
{
  size_t at = femu_storage_form_lead_end(s, lo, hi, ch);
  *first = at;
  return femu_storage_form_trail_start(s, at, hi, ch);
}

#define FM_CRLF(p) (len - p >= 4 && part[p] == 13 && part[p + 1] == 10 && part[p + 2] == 13 && part[p + 3] == 10)
#define FM_LF(p) (len - p >= 2 && part[p] == 10 && part[p + 1] == 10)

/* A CRLF pair has priority over any LF pair, even one occurring earlier. Remember the first LF pair while scanning once. */
static inline size_t form_find(_array const uint8_t *part, size_t len, _out size_t *width)
  _requires(len <= part._length)
  _ensures(return <= len && (*width == 4 || *width == 2 || *width == 0) && *width <= len - return)
  _ensures((*width == 0) == (return == len))
  _ensures(*width == 4 ==> FM_CRLF(return))
  _ensures(_forall(size_t p, (p < len && (*width != 4 || p < return)) ==> !FM_CRLF(p)))
  _ensures(*width == 2 ==> FM_LF(return))
  _ensures(*width != 4 ==> _forall(size_t p, p < return ==> !FM_LF(p)))
{
  *width = 0U;
  size_t i = 0U, lf = len;
  while (i < len)
    _invariant(i <= len && len <= part._length && lf <= len)
    _invariant(lf != len ==> lf < i && FM_LF(lf))
    _invariant(_forall(size_t p, p < i ==> !FM_CRLF(p)))
    _invariant(_forall(size_t p, (p < i && p < lf) ==> !FM_LF(p)))
    _decreases(len - i)
  {
    if (FM_CRLF(i)) {
      *width = 4U;
      return i;
    }
    if (lf == len && FM_LF(i)) lf = i;
    i++;
  }
  *width = lf == len ? 0U : 2U;
  return lf;
}
#undef FM_CRLF
#undef FM_LF

#define FM_CANDIDATE(p) ((p == 0 || body[p - 1] == 10) && _forall(size_t j, j < dlen ==> body[p + j] == delim[j]))
#define FM_BREAK(i) (i == len || body[i] == 13 || body[i] == 10)
#define FM_CLOSE(p) (len - p - dlen >= 2 && body[p + dlen] == 45 && body[p + dlen + 1] == 45)
#define FM_AFTER_BLANKS(p, q) (p + dlen + 2 <= q && q <= len && \
  _forall(size_t k, (p + dlen + 2 <= k && k < q) ==> FEMU_MP_BLANK(body[k])) && (q == len || !FEMU_MP_BLANK(body[q])))
#define FM_NO_EARLIER(n) (_forall(size_t p, (from <= p && p < n && dlen <= len - p && FM_CANDIDATE(p)) ==> \
  !FM_BREAK(p + dlen) && (FM_CLOSE(p) ==> _forall(size_t q, FM_AFTER_BLANKS(p, q) ==> !FM_BREAK(q)))))

/* A delimiter includes the two leading dashes. Its first line match must have an ordinary or closing delimiter tail. */
static inline size_t form_find_delimiter(_array const uint8_t *body, size_t len, size_t from, _array const uint8_t *delim, size_t dlen)
  _requires(len <= body._length && dlen <= delim._length && dlen > 0)
  _ensures(return <= len)
  _ensures(return < len ==> from <= return && dlen <= len - return && FM_CANDIDATE(return))
  _ensures(return < len ==> FM_BREAK(return + dlen) || FM_CLOSE(return))
  _ensures((return < len && FM_CLOSE(return)) ==> _forall(size_t q, FM_AFTER_BLANKS(return, q) ==> FM_BREAK(q)))
  _ensures(FM_NO_EARLIER(return))
{
  if (from > len) return len;
  size_t pos = from;
  while (pos < len && dlen <= len - pos)
    _invariant(from <= pos && pos <= len && len <= body._length && dlen <= delim._length && dlen > 0)
    _invariant(FM_NO_EARLIER(pos))
    _decreases(len - pos)
  {
    if (femu_storage_delim_candidate(body, len, pos, delim, dlen) && femu_storage_delim_tail(body, len, pos + dlen)) return pos;
    pos++;
  }
  return len;
}
#undef FM_CANDIDATE
#undef FM_BREAK
#undef FM_CLOSE
#undef FM_AFTER_BLANKS
#undef FM_NO_EARLIER
#endif
