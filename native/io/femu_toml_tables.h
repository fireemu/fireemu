#ifndef FEMU_TOML_TABLES_H
#define FEMU_TOML_TABLES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A child header belongs to the last row. A bare header cannot reopen the array itself. */
static inline bool femu_toml_visit_row(bool array, bool child, bool has_row)
  _ensures(return == (array && child && has_row))
{
  return array && child && has_row;
}

/* The third component is a bucket name checked by the Storage configuration reader. */
static inline bool femu_toml_cors_path(_array const uint8_t *parent, size_t n, _array const uint8_t *key, size_t m)
  _requires(parent._length == n && key._length == m)
  _ensures(return == (n == 7 && m == 4 &&
           parent[0] == 115 && parent[1] == 116 && parent[2] == 111 && parent[3] == 114 &&
           parent[4] == 97 && parent[5] == 103 && parent[6] == 101 &&
           key[0] == 99 && key[1] == 111 && key[2] == 114 && key[3] == 115))
{
  return n == 7U && m == 4U &&
         parent[0] == 's' && parent[1] == 't' && parent[2] == 'o' && parent[3] == 'r' &&
         parent[4] == 'a' && parent[5] == 'g' && parent[6] == 'e' &&
         key[0] == 'c' && key[1] == 'o' && key[2] == 'r' && key[3] == 's';
}

#endif
