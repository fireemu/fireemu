#ifndef FEMU_TEST_CHECK_H
#define FEMU_TEST_CHECK_H

#include <stdio.h>
#include <stdlib.h>

#if defined(__GNUC__) || defined(__clang__)
#define FEMU_TEST_NOINLINE __attribute__((noinline))
#else
#define FEMU_TEST_NOINLINE
#endif

#define CHECK(cond)                                                               \
  do {                                                                            \
    if (!(cond)) {                                                                \
      fprintf(stderr, "TEST FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
      exit(1);                                                                    \
    }                                                                             \
  } while (0)

#endif
