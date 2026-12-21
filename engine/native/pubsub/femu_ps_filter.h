#ifndef FEMU_PS_FILTER_H
#define FEMU_PS_FILTER_H

/* Subscription filters (`fireemu_core_pubsub::filter`, filter.rs): the documented Cloud Pub/Sub grammar over message
 * attributes.
 *
 *   attributes:key                      the attribute `key` is present
 *   attributes.key = "value"            the attribute `key` equals `value`
 *   attributes.key != "value"           `key` is absent or does not equal `value`
 *   hasPrefix(attributes.key, "prefix") `key` is present and its value starts with `prefix`
 *   NOT <expr>    <expr> AND <expr>    <expr> OR <expr>    ( <expr> )
 *
 * OR binds loosest, then AND, then NOT; keywords ignore ASCII case, `hasPrefix` and `attributes` do not. An empty or
 * whitespace-only filter matches every message. A filter is at most 256 bytes, which bounds everything below: every
 * token takes at least one byte and every tree node consumes at least one token, so the token and node arrays are
 * fixed, and the recursive descent nests at most 64 levels (`NOT` and `(`), so a hostile filter cannot exhaust the
 * stack. The parsed filter owns copies of its source and of its decoded strings; it holds no pointers. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_ps_error.h"
#include "femu_ps_message.h"
#include "femu_slice.h"
#include "pal.h"

#define FEMU_PS_FILTER_MAX_BYTES 256U
#define FEMU_PS_FILTER_MAX_DEPTH 64U
#define FEMU_PS_FILTER_MAX_NODES FEMU_PS_FILTER_MAX_BYTES

typedef enum {
  FEMU_PS_FILTER_HAS = 1,
  FEMU_PS_FILTER_EQ,
  FEMU_PS_FILTER_NE,
  FEMU_PS_FILTER_HAS_PREFIX,
  FEMU_PS_FILTER_NOT,
  FEMU_PS_FILTER_AND,
  FEMU_PS_FILTER_OR
} femu_ps_filter_kind_t;

/* A tree node. Leaves name their key and value as ranges of `strings`; NOT uses `a`, AND/OR use `a` and `b` as node
 * indexes. */
typedef struct {
  uint8_t kind;
  uint16_t a;
  uint16_t b;
  uint16_t c;
  uint16_t d;
} femu_ps_filter_node_t;

typedef struct {
  uint16_t source_len;  /* 0 for the always-true filter */
  uint16_t strings_len;
  uint16_t node_count;  /* 0 for the always-true filter */
  uint16_t root;
  uint8_t source[FEMU_PS_FILTER_MAX_BYTES];
  uint8_t strings[FEMU_PS_FILTER_MAX_BYTES];
  femu_ps_filter_node_t nodes[FEMU_PS_FILTER_MAX_NODES];
} femu_ps_filter_t;

/* The always-true filter (no `filter` on the subscription). */
void femu_ps_filter_init_always(femu_ps_filter_t *f)
  _ensures(f->source_len == 0 && f->strings_len == 0 && f->node_count == 0 && f->root == 0);

/* `Filter::parse`: refuses a filter over 256 bytes, treats a whitespace-only one (Unicode `White_Space`, like Rust's
 * `str::trim`) as always-true, otherwise lexes and parses it with the reference's diagnostics. Bytes that are not
 * UTF-8 (a proto string never carries them) are refused with a local diagnostic. */
bool femu_ps_filter_parse(femu_ps_filter_t *out, const uint8_t *src, size_t len, femu_ps_error_t *err);

/* `Filter::as_str`: the source kept for API round trips ("" for always-true). */
femu_slice_t femu_ps_filter_source(const femu_ps_filter_t *f)
  _ensures(return.len == f->source_len)
  _ensures((_Bool)_inline_pulse($(return.ptr) == ($(f) +! struct_femu_ps_filter_t_anon_1_offsetof_source)));

/* `Filter::matches` against a message's attributes (distinct keys, any order). */
bool femu_ps_filter_matches(const femu_ps_filter_t *f, const femu_ps_attr_t *attrs, size_t count);

/* Lexer character classes (PAL kernels). */
bool femu_ps_filter_is_ident_start(uint8_t b)
  _ensures(return == ((b >= 65 && b <= 90) || (b >= 97 && b <= 122) || b == 95));
/* '.' is deliberately not an identifier byte: it separates `attributes.key`; keys with dots are quoted. */
#define FEMU_PS_IDENT_BYTE(b) ((b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || b == 95 || b == 45 || b == 126 || b == 37 || b == 43)
bool femu_ps_filter_is_ident_byte(uint8_t b)
  _ensures(return == FEMU_PS_IDENT_BYTE(b));
bool femu_ps_filter_is_space(uint8_t b)
  _ensures(return == (b == 32 || b == 9 || b == 10 || b == 13));
/* The end of the identifier that starts at `at` (the first byte at or after `at` that is not an identifier byte). */
size_t femu_ps_filter_ident_end(_array const uint8_t *src, size_t len, size_t at)
  _requires(src._length == len && at <= len)
  _ensures(return >= at && return <= len)
  _ensures(_forall(size_t k, at <= k && k < return ==> FEMU_PS_IDENT_BYTE(src[k])))
  _ensures(return < len ==> !FEMU_PS_IDENT_BYTE(src[return]));

#endif
