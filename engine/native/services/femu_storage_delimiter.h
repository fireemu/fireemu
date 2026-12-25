#ifndef FEMU_STORAGE_DELIMITER_H
#define FEMU_STORAGE_DELIMITER_H
#include "femu_storage_multipart_scan.h"

#define FEMU_ST_LINE_CANDIDATE(k) \
  (((k) == 0 || body[k - 1] == 10) && _forall(size_t j, j < dlen ==> body[k + j] == delim[j]))
#define FEMU_ST_LINE_END(a) ((a) == len || FEMU_MP_LINE_BREAK(body[a]))
#define FEMU_ST_CLOSE_AT(a) (len - (a) >= 2 && body[a] == 45 && body[(a) + 1] == 45)
#define FEMU_ST_END_OF_PADDING(a, q) \
  ((a) + 2 <= (q) && (q) <= len && _forall(size_t i, ((a) + 2 <= i && i < (q)) ==> FEMU_MP_BLANK(body[i])) && \
   ((q) == len || !FEMU_MP_BLANK(body[q])))
#define FEMU_ST_LINE_ACCEPTS(a) \
  (FEMU_ST_LINE_END(a) || (FEMU_ST_CLOSE_AT(a) && _forall(size_t q, FEMU_ST_END_OF_PADDING(a, q) ==> FEMU_ST_LINE_END(q))))
#define FEMU_ST_LINE_REJECTS(a) \
  (!FEMU_ST_LINE_END(a) && (!FEMU_ST_CLOSE_AT(a) || _forall(size_t q, FEMU_ST_END_OF_PADDING(a, q) ==> !FEMU_ST_LINE_END(q))))
#define FEMU_ST_NO_LINE_BEFORE(stop) \
  _forall(size_t k, (from <= k && k < (stop) && k <= len && dlen <= len - k && FEMU_ST_LINE_CANDIDATE(k)) ==> \
                     FEMU_ST_LINE_REJECTS(k + dlen))

/* The first delimiter line from the given offset. The caller constructs a nonempty delimiter with the two leading dashes. */
static inline bool se_find_delimiter(_array const uint8_t *body, size_t len, size_t from,
                                     _array const uint8_t *delim, size_t dlen, size_t *out_pos)
  _requires(len <= body._length && 0 < dlen && dlen <= delim._length)
  _ensures(return ==> (from <= *out_pos && *out_pos < len && dlen <= len - *out_pos))
  _ensures(return ==> (FEMU_ST_LINE_CANDIDATE(*out_pos) && FEMU_ST_LINE_ACCEPTS(*out_pos + dlen)))
  _ensures(return ==> FEMU_ST_NO_LINE_BEFORE(*out_pos))
  _ensures(!return ==> (*out_pos == _old(*out_pos) && FEMU_ST_NO_LINE_BEFORE(len)))
{
  if (from > len) return false;
  size_t pos = from;
  while (dlen <= len - pos)
    _invariant(from <= pos && pos <= len && len <= body._length && 0 < dlen && dlen <= delim._length)
    _invariant(*out_pos == _old(*out_pos) && FEMU_ST_NO_LINE_BEFORE(pos))
    _decreases(len - pos)
  {
    if (femu_storage_delim_candidate(body, len, pos, delim, dlen) && femu_storage_delim_tail(body, len, pos + dlen)) {
      *out_pos = pos;
      return true;
    }
    pos++;
  }
  return false;
}

#undef FEMU_ST_NO_LINE_BEFORE
#undef FEMU_ST_LINE_REJECTS
#undef FEMU_ST_LINE_ACCEPTS
#undef FEMU_ST_END_OF_PADDING
#undef FEMU_ST_CLOSE_AT
#undef FEMU_ST_LINE_END
#undef FEMU_ST_LINE_CANDIDATE

#endif
