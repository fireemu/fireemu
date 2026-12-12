#ifndef FEMU_APPCHECK_TOML_H
#define FEMU_APPCHECK_TOML_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Match the two decoded key components of [[appCheck.apps]], including their lengths. */
static inline bool femu_appcheck_toml_path(_array const uint8_t *parent, size_t parent_len,
                                            _array const uint8_t *key, size_t key_len)
  _requires(parent._length == parent_len && key._length == key_len)
  _ensures(return == (parent_len == 8 && key_len == 4 &&
                       parent[0] == 97 && parent[1] == 112 && parent[2] == 112 && parent[3] == 67 &&
                       parent[4] == 104 && parent[5] == 101 && parent[6] == 99 && parent[7] == 107 &&
                       key[0] == 97 && key[1] == 112 && key[2] == 112 && key[3] == 115))
{
  return parent_len == 8U && key_len == 4U &&
         parent[0] == 'a' && parent[1] == 'p' && parent[2] == 'p' && parent[3] == 'C' &&
         parent[4] == 'h' && parent[5] == 'e' && parent[6] == 'c' && parent[7] == 'k' &&
         key[0] == 'a' && key[1] == 'p' && key[2] == 'p' && key[3] == 's';
}

#endif
