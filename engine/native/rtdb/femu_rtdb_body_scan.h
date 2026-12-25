#ifndef FEMU_RTDB_BODY_SCAN_H
#define FEMU_RTDB_BODY_SCAN_H
/* What the contract of femu_rtdb_body_malformed_len (femu_rtdb_body.c) says: how Java's UTF-8 decoder splits a body
 * into well-formed sequences and malformed ones, each replaced by one U+FFFD. */

#include "femu_slice.h"

/* Whether a well-formed UTF-8 sequence starts the `len` bytes. */
#define FEMU_RTDB_BODY_UTF8_OK(b, len)                                                                                    \
  ((len) >= 1 && ((b)[0] < 128 || ((len) >= 2 && FEMU_UTF8_IS2((b)[0], (b)[1])) ||                             \
                  ((len) >= 3 && FEMU_UTF8_IS3((b)[0], (b)[1], (b)[2])) ||                                       \
                  ((len) >= 4 && FEMU_UTF8_IS4((b)[0], (b)[1], (b)[2], (b)[3]))))
/* The lowest and highest second byte the lead `a` accepts. */
#define FEMU_RTDB_BODY_SECOND_LOW(a) ((a) == 224 ? 160 : ((a) == 240 ? 144 : 128))
#define FEMU_RTDB_BODY_SECOND_HIGH(a) ((a) == 237 ? 159 : ((a) == 244 ? 143 : 191))
/* How many bytes of a malformed sequence Java replaces with one U+FFFD (the bytes are not well formed). */
#define FEMU_RTDB_BODY_MALFORMED(b, len)                                                                                  \
  (((b)[0] < 194 || (b)[0] > 244 || (len) < 2) ? 1 :                                                             \
   (((b)[0] == 237 && (b)[1] >= 160 && (b)[1] <= 191) ? (((len) >= 3 && FEMU_UTF8_CONT((b)[2])) ? 3 : 2) :                        \
    (((b)[1] < FEMU_RTDB_BODY_SECOND_LOW((b)[0]) || (b)[1] > FEMU_RTDB_BODY_SECOND_HIGH((b)[0])) ? 1 :                               \
     (((len) < 3 || !FEMU_UTF8_CONT((b)[2])) ? 2 : 3))))

#endif
