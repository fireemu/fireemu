#ifndef FEMU_STORAGE_MD5_H
#define FEMU_STORAGE_MD5_H
#include <stdint.h>
#include "pal.h"

/* The MD5 state of Storage's streaming digests (femu_storage.c `st_md5_*`): RFC 1321's initial words A, B, C, D. */
static inline void st_md5_init(_array uint32_t *st)
  _requires(st._length == 4)
  _ensures(st._length == 4)
  _ensures(st[0] == 1732584193 && st[1] == 4023233417 && st[2] == 2562383102 && st[3] == 271733878)
{
  st[0] = 0x67452301U;
  st[1] = 0xefcdab89U;
  st[2] = 0x98badcfeU;
  st[3] = 0x10325476U;
}

#endif
