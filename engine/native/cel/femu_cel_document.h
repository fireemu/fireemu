#ifndef FEMU_CEL_DOCUMENT_H
#define FEMU_CEL_DOCUMENT_H

#include "femu_bytes_decide.h"
#include "femu_cel_text.h"

/* A Firestore document has the prefix databases/{the request's database}/documents and at least one collection/id pair. */
static inline bool cel_is_request_database_document(size_t count, _array const uint8_t *head, size_t nh,
                                                     _array const uint8_t *database, size_t nb, _array const uint8_t *branch, size_t nr,
                                                     _array const uint8_t *requested, size_t nq)
  _requires(nh <= head._length && nr <= branch._length && nb == database._length && nq == requested._length)
  _ensures(return == (count >= 5 && (count - 3) % 2 == 0 &&
                      nh == 9 && head[0] == 100 && head[1] == 97 && head[2] == 116 && head[3] == 97 && head[4] == 98 &&
                      head[5] == 97 && head[6] == 115 && head[7] == 101 && head[8] == 115 &&
                      nr == 9 && branch[0] == 100 && branch[1] == 111 && branch[2] == 99 && branch[3] == 117 && branch[4] == 109 &&
                      branch[5] == 101 && branch[6] == 110 && branch[7] == 116 && branch[8] == 115 &&
                      nb == nq && _forall(size_t j, j < nb ==> database[j] == requested[j])))
{
  if (!femu_cel_document_path_count(count) || nh != 9U || nr != 9U) return false;
  if (head[0] != 'd' || head[1] != 'a' || head[2] != 't' || head[3] != 'a' || head[4] != 'b' ||
      head[5] != 'a' || head[6] != 's' || head[7] != 'e' || head[8] != 's') return false;
  if (branch[0] != 'd' || branch[1] != 'o' || branch[2] != 'c' || branch[3] != 'u' || branch[4] != 'm' ||
      branch[5] != 'e' || branch[6] != 'n' || branch[7] != 't' || branch[8] != 's') return false;
  return femu_bytes_eq(database, nb, requested, nq);
}

#endif
