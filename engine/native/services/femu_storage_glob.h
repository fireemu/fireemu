#ifndef FEMU_STORAGE_GLOB_H
#define FEMU_STORAGE_GLOB_H

/* The glob syntax of the JSON API's `matchGlob` list filter (reference `crates/fireemu-core-storage/src/glob.rs`).
 *
 * `*` matches any run of characters except `/`, `**` any run including `/`, `?` one character except `/`, `[...]` one
 * character of a set or range (`[!...]` and `[^...]` negate it; a set never matches `/`), `{a,b}` any of the
 * alternatives, and `\` takes the next character literally. `**` followed by `/` may match no directory at all.
 * `femu_st_glob_validate` reports the patterns production refuses; `femu_st_glob_compile` reads such a pattern
 * literally, as it does a `}` that closes nothing and a `,` outside braces.
 *
 * A pattern is compiled once into a small program and matched by simulating all of its states side by side, one name
 * character at a time: the time is the program length times the name length, and nothing recurses. Characters are
 * Unicode scalar values; a byte that is not part of well-formed UTF-8 stands for U+FFFD, as Rust's lossy decoding of
 * the query reads it. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_slice.h"

/* The longest pattern production accepts, in bytes of UTF-8 (recorded). */
#define FEMU_ST_GLOB_MAX_PATTERN_BYTES 1024U

typedef struct femu_st_glob_inst femu_st_glob_inst_t;

typedef struct {
  femu_st_glob_inst_t *program;
  size_t len;
  uint32_t (*ranges)[2];
  /* The matcher's buffers, sized for the program and reused by every match. */
  uint32_t *current, *next, *seen, *pending;
  size_t current_len, next_len;
  uint32_t generation;
} femu_st_glob_t;

/* Production's refusal of `pattern` written into `msg` (`validate`): a pattern over 1024 bytes, a `[` that never closes
 * and a `{` that never closes, the index counted in characters. `false` when the pattern is accepted (`msg` then
 * holds an empty string). */
bool femu_st_glob_refusal(femu_slice_t pattern, char *msg, size_t cap);

/* Compiles `pattern` into `out` with its buffers in `arena`. `false` only when out of memory. */
bool femu_st_glob_compile(femu_slice_t pattern, femu_arena_t *arena, femu_st_glob_t *out);

/* Whether the whole of `name` matches. */
bool femu_st_glob_matches(femu_st_glob_t *glob, femu_slice_t name);

#endif
