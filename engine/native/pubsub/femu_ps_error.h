#ifndef FEMU_PS_ERROR_H
#define FEMU_PS_ERROR_H

/* Error model of the Pub/Sub core (`fireemu_core_pubsub::error`, `error.rs`): a canonical status class plus the
 * human-readable message the reference formats. The core never speaks gRPC or HTTP; the adapter maps the class.
 *
 * Messages are heap strings because several of them echo request input of any length (a full resource name, an
 * oversized attribute key). `femu_ps_error_reset` frees one; a validator that fails always leaves a message (or, when
 * the allocation itself failed, a NULL message with `out_of_memory` set). */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_slice.h"

/* In PAL, each literal address is identified by all bytes through the terminating NUL. */
#define FEMU_PS_LITERAL(...) ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (__VA_ARGS__)))

typedef enum {
  FEMU_PS_OK = 0,
  FEMU_PS_INVALID_ARGUMENT,
  FEMU_PS_NOT_FOUND,
  FEMU_PS_ALREADY_EXISTS,
  FEMU_PS_FAILED_PRECONDITION,
  FEMU_PS_RESOURCE_EXHAUSTED,
  FEMU_PS_UNIMPLEMENTED
} femu_ps_code_t;

typedef _plain struct {
  femu_ps_code_t code;
  _nullable char *message; /* NUL-terminated; NULL while code is FEMU_PS_OK or after an allocation failure */
  size_t message_len; /* bytes before the terminator */
  _nullable const char *schema_reason; /* Static ErrorInfo reason. */
  _nullable char *revision_info; /* Owned publish diagnostic. */
  size_t tag_position, position; /* Unknown wire field when position is nonzero. */
  bool out_of_memory; /* the message could not be allocated (the code is still set) */
} femu_ps_error_t;

/* The canonical upper-case name (`Code::as_str`), e.g. "INVALID_ARGUMENT"; "OK" for FEMU_PS_OK. */
const char *femu_ps_code_name(femu_ps_code_t code)
  _ensures(code == 0 ==> return == FEMU_PS_LITERAL(79y :: 75y :: 0y :: []))
  _ensures(code == 1 ==> return == FEMU_PS_LITERAL(73y :: 78y :: 86y :: 65y :: 76y :: 73y :: 68y :: 95y :: 65y :: 82y :: 71y :: 85y :: 77y :: 69y :: 78y :: 84y :: 0y :: []))
  _ensures(code == 2 ==> return == FEMU_PS_LITERAL(78y :: 79y :: 84y :: 95y :: 70y :: 79y :: 85y :: 78y :: 68y :: 0y :: []))
  _ensures(code == 3 ==> return == FEMU_PS_LITERAL(65y :: 76y :: 82y :: 69y :: 65y :: 68y :: 89y :: 95y :: 69y :: 88y :: 73y :: 83y :: 84y :: 83y :: 0y :: []))
  _ensures(code == 4 ==> return == FEMU_PS_LITERAL(70y :: 65y :: 73y :: 76y :: 69y :: 68y :: 95y :: 80y :: 82y :: 69y :: 67y :: 79y :: 78y :: 68y :: 73y :: 84y :: 73y :: 79y :: 78y :: 0y :: []))
  _ensures(code == 5 ==> return == FEMU_PS_LITERAL(82y :: 69y :: 83y :: 79y :: 85y :: 82y :: 67y :: 69y :: 95y :: 69y :: 88y :: 72y :: 65y :: 85y :: 83y :: 84y :: 69y :: 68y :: 0y :: []))
  _ensures(code == 6 ==> return == FEMU_PS_LITERAL(85y :: 78y :: 73y :: 77y :: 80y :: 76y :: 69y :: 77y :: 69y :: 78y :: 84y :: 69y :: 68y :: 0y :: []))
  _ensures(code > 6 ==> return == FEMU_PS_LITERAL(85y :: 78y :: 75y :: 78y :: 79y :: 87y :: 78y :: 0y :: []));

void femu_ps_error_init(femu_ps_error_t *err)
  _ensures(err->code == FEMU_PS_OK && err->message == NULL && err->message_len == 0 && !err->out_of_memory);
/* Frees the message and returns the error to FEMU_PS_OK. */
void femu_ps_error_reset(femu_ps_error_t *err);
/* The message, or "" when there is none. */
const char *femu_ps_error_message(const femu_ps_error_t *err)
  _ensures(err->message != NULL ==> return == err->message)
  _ensures(err->message == NULL ==> return == FEMU_PS_LITERAL(0y :: []));

/* A growable byte buffer used to format messages. Any allocation failure is sticky (`failed`). */
typedef _plain struct {
  char *ptr;
  size_t len;
  size_t cap;
  bool failed;
} femu_ps_buf_t;

void femu_ps_buf_init(femu_ps_buf_t *b)
  _ensures(b->ptr == NULL && b->len == 0 && b->cap == 0 && !b->failed);
void femu_ps_buf_free(femu_ps_buf_t *b);
void femu_ps_buf_bytes(femu_ps_buf_t *b, const void *bytes, size_t len);
void femu_ps_buf_str(femu_ps_buf_t *b, const char *s);
void femu_ps_buf_slice(femu_ps_buf_t *b, femu_slice_t s);
void femu_ps_buf_u64(femu_ps_buf_t *b, uint64_t v);
/* Appends one Unicode scalar as UTF-8 (the caller passes a valid scalar). */
void femu_ps_buf_scalar(femu_ps_buf_t *b, uint32_t scalar);
/* Appends Rust's `{:?}` of a `&str` (`impl Debug for str`): the quoted string with `\"`, `\\`, `\n`, `\t`, `\r`, `\0`
 * and `\u{hex}` for every scalar `char::escape_debug` escapes (control, private use, whitespace other than the ASCII
 * space, grapheme extenders, default ignorables, format controls and unassigned scalars of Rust 1.100's Unicode).
 * `text` must be valid UTF-8. */
void femu_ps_buf_debug_str(femu_ps_buf_t *b, const uint8_t *text, size_t len);

/* Moves the buffer into `err` as its message with `code` (the buffer is left empty). Returns false so a validator can
 * `return femu_ps_fail_buf(...)`. A NULL `err` only frees the buffer. */
bool femu_ps_fail_buf(femu_ps_error_t *err, femu_ps_code_t code, femu_ps_buf_t *b);
/* Sets `err` to `code` with a copy of the C string `message`. Returns false. */
bool femu_ps_fail(femu_ps_error_t *err, femu_ps_code_t code, const char *message);
/* RESOURCE_EXHAUSTED "out of memory", marking `err` as out of memory; returns false. */
bool femu_ps_fail_oom(femu_ps_error_t *err);

/* Whether `char::escape_debug` (in a `str`) writes `scalar` as `\u{...}` (generated/femu_ps_debug_table.c). */
bool femu_ps_debug_escapes_scalar(uint32_t scalar);

/* Decodes the UTF-8 scalar starting at `at`: `*step` receives its byte length (as femu_utf8_step, 0 when the bytes there
 * are not UTF-8, and then the byte itself is returned). */
uint32_t femu_ps_utf8_scalar_at(_array const uint8_t *text, size_t len, size_t at, _out size_t *step)
  _requires(text._length == len && at < len)
  _ensures(*step <= 4 && *step <= len - at)
  _ensures((*step == 1) == (text[at] < 128))
  _ensures(len - at >= 2 ==> ((*step == 2) == FEMU_UTF8_IS2(text[at], text[at + 1])))
  _ensures(len - at >= 3 ==> ((*step == 3) == FEMU_UTF8_IS3(text[at], text[at + 1], text[at + 2])))
  _ensures(len - at >= 4 ==> ((*step == 4) == FEMU_UTF8_IS4(text[at], text[at + 1], text[at + 2], text[at + 3])))
  _ensures((*step == 0 || *step == 1) ==> return == text[at])
  _ensures(*step == 2 ==> return == (text[at] % 32) * 64 + text[at + 1] % 64)
  _ensures(*step == 3 ==> return == (text[at] % 16) * 4096 + (text[at + 1] % 64) * 64 + text[at + 2] % 64)
  _ensures(*step == 4 ==> return == (text[at] % 8) * 262144 + (text[at + 1] % 64) * 4096 + (text[at + 2] % 64) * 64 +
                                    text[at + 3] % 64);

#endif
