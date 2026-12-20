#ifndef FEMU_PIPELINE_SPELLING_DECISIONS_H
#define FEMU_PIPELINE_SPELLING_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Recognize exactly collection, collection_group, documents and database. */
static inline bool fs_is_source(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == ((n == 10 && s[0] == 99 && s[1] == 111 && s[2] == 108 && s[3] == 108 && s[4] == 101 && s[5] == 99 && s[6] == 116 && s[7] == 105 && s[8] == 111 && s[9] == 110) ||
                      (n == 16 && s[0] == 99 && s[1] == 111 && s[2] == 108 && s[3] == 108 && s[4] == 101 && s[5] == 99 && s[6] == 116 && s[7] == 105 && s[8] == 111 && s[9] == 110 && s[10] == 95 && s[11] == 103 && s[12] == 114 && s[13] == 111 && s[14] == 117 && s[15] == 112) ||
                      (n == 9 && s[0] == 100 && s[1] == 111 && s[2] == 99 && s[3] == 117 && s[4] == 109 && s[5] == 101 && s[6] == 110 && s[7] == 116 && s[8] == 115) ||
                      (n == 8 && s[0] == 100 && s[1] == 97 && s[2] == 116 && s[3] == 97 && s[4] == 98 && s[5] == 97 && s[6] == 115 && s[7] == 101)))
{
  if (n == 10U) return s[0] == 'c' && s[1] == 'o' && s[2] == 'l' && s[3] == 'l' && s[4] == 'e' && s[5] == 'c' && s[6] == 't' && s[7] == 'i' && s[8] == 'o' && s[9] == 'n';
  if (n == 16U) return s[0] == 'c' && s[1] == 'o' && s[2] == 'l' && s[3] == 'l' && s[4] == 'e' && s[5] == 'c' && s[6] == 't' && s[7] == 'i' && s[8] == 'o' && s[9] == 'n' && s[10] == '_' && s[11] == 'g' && s[12] == 'r' && s[13] == 'o' && s[14] == 'u' && s[15] == 'p';
  if (n == 9U) return s[0] == 'd' && s[1] == 'o' && s[2] == 'c' && s[3] == 'u' && s[4] == 'm' && s[5] == 'e' && s[6] == 'n' && s[7] == 't' && s[8] == 's';
  if (n == 8U) return s[0] == 'd' && s[1] == 'a' && s[2] == 't' && s[3] == 'a' && s[4] == 'b' && s[5] == 'a' && s[6] == 's' && s[7] == 'e';
  return false;
}

/* Recognize exactly add_fields, distinct and aggregate. */
static inline bool fs_is_alias_stage(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == ((n == 10 && s[0] == 97 && s[1] == 100 && s[2] == 100 && s[3] == 95 && s[4] == 102 && s[5] == 105 && s[6] == 101 && s[7] == 108 && s[8] == 100 && s[9] == 115) ||
                      (n == 8 && s[0] == 100 && s[1] == 105 && s[2] == 115 && s[3] == 116 && s[4] == 105 && s[5] == 110 && s[6] == 99 && s[7] == 116) ||
                      (n == 9 && s[0] == 97 && s[1] == 103 && s[2] == 103 && s[3] == 114 && s[4] == 101 && s[5] == 103 && s[6] == 97 && s[7] == 116 && s[8] == 101)))
{
  if (n == 10U) return s[0] == 'a' && s[1] == 'd' && s[2] == 'd' && s[3] == '_' && s[4] == 'f' && s[5] == 'i' && s[6] == 'e' && s[7] == 'l' && s[8] == 'd' && s[9] == 's';
  if (n == 8U) return s[0] == 'd' && s[1] == 'i' && s[2] == 's' && s[3] == 't' && s[4] == 'i' && s[5] == 'n' && s[6] == 'c' && s[7] == 't';
  if (n == 9U) return s[0] == 'a' && s[1] == 'g' && s[2] == 'g' && s[3] == 'r' && s[4] == 'e' && s[5] == 'g' && s[6] == 'a' && s[7] == 't' && s[8] == 'e';
  return false;
}

/* Zero for an ordinary key, one for the bare document name and two for its quoted form. */
static inline uint32_t femu_alias_name_kind(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == ((n == 8 && s[0] == 95 && s[1] == 95 && s[2] == 110 && s[3] == 97 && s[4] == 109 && s[5] == 101 && s[6] == 95 && s[7] == 95) ? 1 :
                      (n == 10 && s[0] == 96 && s[1] == 95 && s[2] == 95 && s[3] == 110 && s[4] == 97 && s[5] == 109 && s[6] == 101 && s[7] == 95 && s[8] == 95 && s[9] == 96) ? 2 : 0))
{
  if (n == 8U) return s[0] == '_' && s[1] == '_' && s[2] == 'n' && s[3] == 'a' && s[4] == 'm' && s[5] == 'e' && s[6] == '_' && s[7] == '_' ? 1U : 0U;
  if (n == 10U) return s[0] == '`' && s[1] == '_' && s[2] == '_' && s[3] == 'n' && s[4] == 'a' && s[5] == 'm' && s[6] == 'e' && s[7] == '_' && s[8] == '_' && s[9] == '`' ? 2U : 0U;
  return 0U;
}

#endif
