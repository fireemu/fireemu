#ifndef FEMU_RTDB_JSON_H
#define FEMU_RTDB_JSON_H

/* JSON text of the Realtime Database: reading request bodies and rendering answers
 * (fireemu-adapter-database/src/json_parse.rs, json_text.rs, body_text.rs).
 *
 * Reading. Numbers are read exactly: an integer that fits an i64 stays an integer, any other number is the correctly
 * rounded double of its text, and a number beyond the double range is the string `Infinity` or `-Infinity`, as the
 * official emulator stores it. Every object key can be recorded with the line and column of its opening quote, so a
 * refused key is reported where the official emulator reports it. The value read is a `femu_rtdb_json_t` whose
 * objects hold their members sorted by the bytes of their keys, each key once (femu_rtdb_node.h).
 *
 * Rendering. Answers follow the official emulator: keys in the server's key order (`femu_rtdb_name_compare`, with
 * `.value` first), doubles in Java's `Double.toString` form, children whose keys are dense array indexes as arrays,
 * and Jackson's layout for `print=pretty`.
 *
 * Everything read is allocated in the caller's arena. Nesting deeper than FEMU_RTDB_JSON_MAX_NESTING levels below the
 * outermost value is refused when read and when rendered, so neither exhausts the stack. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_rtdb_body_scan.h"
#include "femu_rtdb_error.h"
#include "femu_rtdb_node.h"
#include "femu_rtdb_tree.h"
#include "pal.h"

/* --- Reading --- */

/* How a lone surrogate escape (`"\ud83d"` without its pair) in a string is read (`Lone`). */
typedef enum {
  /* The text is refused. */
  FEMU_RTDB_JSON_LONE_REFUSE = 0,
  /* In a string value, `lone_with` (the official emulator stores `?`); a key is still refused. */
  FEMU_RTDB_JSON_LONE_REPLACE,
  /* In any string, key or value, `lone_with`. */
  FEMU_RTDB_JSON_LONE_REPLACE_ALL,
  /* A WebSocket frame: `?` in a value, U+0000 in a key and in the path of the message (`d.b.p`), which no key and no
   * path may hold; one inside `d.b.authvar` refuses the frame. The reader tracks the location three levels deep. */
  FEMU_RTDB_JSON_LONE_FRAME,
} femu_rtdb_json_lone_t;

/* How the members of an object are put together (`Members`). */
typedef enum {
  /* A repeated key keeps its last value. */
  FEMU_RTDB_JSON_MEMBERS_LAST = 0,
  /* As the official emulator's REST parser reads them, one after another, in the objects `official_from_depth`
   * levels down and deeper (json_parse.rs `OfficialObject`); objects above keep the last value:
   * - `.priority` keeps its last value, and is refused unless it is a null, a number, a string or an object holding
   *   `.sv`;
   * - `.value` and `.sv` make the object a leaf, the later of them winning. `.value` is refused after a child that
   *   writes something and when it is a null, an object or an array; `.sv` drops the children before it and is
   *   refused when it names no server value;
   * - a child is refused once the object is a leaf. A child that writes nothing (a null, or an object or array of
   *   nothing but such values) does not replace an earlier child of the same key; any other does. */
  FEMU_RTDB_JSON_MEMBERS_OFFICIAL,
  /* Every value a repeated key was given, merged: what the official emulator measures for its path-length limit. */
  FEMU_RTDB_JSON_MEMBERS_UNION,
} femu_rtdb_json_members_t;

/* An object key and where it starts (`KeyAt`). */
typedef struct {
  const uint8_t *key;
  size_t key_len;
  /* The 1-based line and column (in characters) of the opening quote. */
  size_t line;
  size_t column;
  /* How many objects and arrays enclose the key's object (0 for the outermost). */
  size_t depth;
} femu_rtdb_json_key_at_t;

typedef struct {
  femu_rtdb_json_lone_t lone;
  /* The scalar value a lone surrogate is read as under REPLACE and REPLACE_ALL (`?` in every caller of the server). */
  uint32_t lone_with;
  femu_rtdb_json_members_t members;
  size_t official_from_depth;
  /* Whether to list the keys in document order. */
  bool record_keys;
  /* Whether to stop after the first value (`parse_prefix`) rather than refuse what follows it. */
  bool prefix;
} femu_rtdb_json_read_opts_t;

typedef struct {
  const femu_rtdb_json_t *json;
  /* The keys in document order, when asked for. */
  const femu_rtdb_json_key_at_t *keys;
  size_t key_count;
  /* Whether a lone surrogate escape was replaced. */
  bool replaced;
  /* Whether an object repeats a key, holds `.value` or `.sv` beside another member (other than `.priority`), or holds
   * a null `.value`: the bodies the official reading can differ on (`NotedBody::irregular`). Set under
   * FEMU_RTDB_JSON_MEMBERS_LAST only. */
  bool irregular;
  /* The same without the null `.value` alone (`NotedBody::mixed`). */
  bool mixed;
  /* Whether the outermost object's last `iat` member is a number as the official emulator reads one: a number
   * literal that is not an integer beyond the i64 range (`parse_claims`). */
  bool iat_is_number;
  /* The bytes read: the whole text, or under `prefix` the offset just after the value. */
  size_t consumed;
} femu_rtdb_json_read_t;

typedef enum {
  FEMU_RTDB_JSON_READ_OK = 0,
  /* The text is not one JSON value (`ParseError`); text that is not UTF-8 is refused as well. */
  FEMU_RTDB_JSON_READ_SYNTAX,
  /* Memory ran out. */
  FEMU_RTDB_JSON_READ_OOM,
} femu_rtdb_json_read_err_t;

/* Reads `text`. `opts` may be NULL (`parse`: lone surrogates refused, the last of a repeated key, no keys). On an
 * error `*out` is zeroed. */
femu_rtdb_json_read_err_t femu_rtdb_json_read(const uint8_t *text, size_t len, const femu_rtdb_json_read_opts_t *opts,
                                              femu_arena_t *arena, femu_rtdb_json_read_t *out);

/* Whether `json` stores nothing: a null, or an object or array of nothing but such values (`writes_nothing`). */
bool femu_rtdb_json_writes_nothing(const femu_rtdb_json_t *json);

/* The member `key` of an object; NULL when `json` is not an object or does not hold it. */
const femu_rtdb_json_t *femu_rtdb_json_member(const femu_rtdb_json_t *json, const char *key);

/* ParseError has no position. Only a rejected key has a location, taken from the opening quote.
 * PATCH uses its own wording regardless of the underlying refusal. */
typedef enum {
  FEMU_RTDB_DIAG_NONE,
  FEMU_RTDB_DIAG_SYNTAX,
  FEMU_RTDB_DIAG_PATCH,
  FEMU_RTDB_DIAG_KEY,
} femu_rtdb_json_diag_kind_t;

typedef struct {
  femu_rtdb_json_diag_kind_t kind;
  size_t line;
  size_t column;
} femu_rtdb_json_diag_t;

femu_rtdb_json_diag_t femu_rtdb_json_key_diag(const femu_rtdb_json_key_at_t *keys, size_t count);

/* Returns a static message, or the caller's buffer for a key diagnostic. */
#define FEMU_RTDB_JSON_DIAG_BYTES 200U
const char *femu_rtdb_json_render_diag(femu_rtdb_json_diag_t diag, char *text);

/* --- Request bodies (femu_rtdb_body.c) --- */

/* The length of the malformed sequence `bytes` begins with, as Java's UTF-8 decoder reads it: the maximal subpart
 * of the standard, except that a surrogate code point in three bytes (`ED A0..BF xx`) is one sequence, and its
 * first two bytes are when the third is no continuation byte. 0 when `bytes` begins with a well-formed sequence
 * (or `len` is 0). A sequence cut by the end is malformed to the end. */
size_t femu_rtdb_body_malformed_len(_array const uint8_t *bytes, size_t len)
  _requires(bytes._length == len)
  _ensures((len == 0 || FEMU_RTDB_BODY_UTF8_OK(bytes, len)) ==> return == 0)
  _ensures(!(len == 0 || FEMU_RTDB_BODY_UTF8_OK(bytes, len)) ==> return == FEMU_RTDB_BODY_MALFORMED(bytes, len));

/* `decode_as_official`: `bytes` as the official emulator decodes a body, each malformed sequence read as one
 * U+FFFD. `*utf8` says whether the bytes were UTF-8, in which case `*text` is `bytes` itself; otherwise the text is
 * allocated in `arena`. False when memory ran out. */
bool femu_rtdb_body_decode(const uint8_t *bytes, size_t len, femu_arena_t *arena, const uint8_t **text,
                           size_t *text_len, bool *utf8);

/* The method a body is read for (rest.rs `Reading`). */
typedef enum {
  FEMU_RTDB_BODY_PUT = 0,
  /* The body is pushed: its replaced members are measured for the path-length limit. */
  FEMU_RTDB_BODY_POST,
  /* The members of the body are the paths it writes; the values below them are read as any other value. */
  FEMU_RTDB_BODY_PATCH,
} femu_rtdb_body_method_t;

typedef enum {
  /* The body was read; `json` is NULL when it is refused as data (the parse text of the method). */
  FEMU_RTDB_BODY_OK = 0,
  /* No body: `No data supplied.` */
  FEMU_RTDB_BODY_EMPTY,
  /* The strict profile refuses a body that is not UTF-8 before it is read (the parse text of the method). */
  FEMU_RTDB_BODY_NOT_UTF8,
  /* Memory ran out. */
  FEMU_RTDB_BODY_OOM,
} femu_rtdb_body_err_t;

/* A write body as the REST surface reads it (rest.rs `parse_body`, `body`). */
typedef struct {
  /* Both profiles apply official member order and reject lone null .value. Strict also rejects lone surrogates. */
  const femu_rtdb_json_t *json;
  /* POST: every member the official emulator read, replaced ones included, when that is more than `json`; NULL
   * otherwise. Check it with femu_rtdb_body_push_fits as well. */
  const femu_rtdb_json_t *measured;
  /* The members of an object body in the order they were sent (a repeated key each time it was sent). */
  const femu_rtdb_json_key_at_t *order;
  size_t order_count;
  /* The first key, in document order, that a write refuses (`first_refused_key`). */
  bool has_refused_key;
  size_t refused_line;
  size_t refused_column;
  /* Whether the body was UTF-8. */
  bool utf8;
  /* Whether a lone surrogate escape in a value was read as `?`. */
  bool replaced_lone_surrogate;
} femu_rtdb_body_t;

/* Reads the body of a write. `strict` is the strict profile (`production_shapes`). */
femu_rtdb_body_err_t femu_rtdb_body_read(const uint8_t *bytes, size_t len, femu_rtdb_body_method_t method,
                                         bool strict, femu_arena_t *arena, femu_rtdb_body_t *out);

/* `extra_key_bytes`: the key bytes the official emulator adds below a value's place; false when the value writes
 * nothing. A leaf, a leaf with `.value` and a server value add nothing. An object adds its longest key (`.priority`
 * counted when present) plus the largest addition of its children; an array adds the digits of its length plus the
 * largest addition of its items. Only children that write something count. */
bool femu_rtdb_body_extra_key_bytes(const femu_rtdb_json_t *json, size_t *out);

/* `push_fits`: whether the official emulator accepts a push of `value` at the child of `parent` named by a key of
 * `child_key_len` bytes for its length. Two measures hold, each against the path-length limit: every place a value
 * that is not null writes, separators counted; and the keys of the child summed without separators plus the value's
 * extra key bytes. */
bool femu_rtdb_body_push_fits(const femu_rtdb_json_t *value, const femu_rtdb_path_t *parent, size_t child_key_len,
                              const femu_rtdb_limits_t *limits);

/* --- Rendering --- */

/* The layout of rendered JSON (`Style`). */
typedef enum {
  /* No whitespace (the default answer). */
  FEMU_RTDB_JSON_COMPACT = 0,
  /* `print=pretty`: Jackson's layout. */
  FEMU_RTDB_JSON_PRETTY,
} femu_rtdb_json_style_t;

/* Rendered text: a growing buffer the caller frees with femu_rtdb_text_free. Zero it before the first use. The bytes
 * are not NUL-terminated. */
typedef struct {
  uint8_t *bytes;
  size_t len;
  size_t cap;
} femu_rtdb_text_t;

void femu_rtdb_text_free(femu_rtdb_text_t *text);

/* Appends `len` bytes; false when memory ran out. */
bool femu_rtdb_text_append(femu_rtdb_text_t *text, const uint8_t *bytes, size_t len);

/* JSON whose object members come in a given order rather than the server's key order: what the official emulator
 * writes from a Scala map (a query range, a shallow read, a PATCH echo). Either `value` (written as
 * femu_rtdb_json_render writes it) or `count` members. */
typedef struct femu_rtdb_json_ordered femu_rtdb_json_ordered_t;

typedef struct {
  const uint8_t *key;
  size_t key_len;
  const femu_rtdb_json_ordered_t *value;
} femu_rtdb_json_ordered_member_t;

struct femu_rtdb_json_ordered {
  const femu_rtdb_json_t *value;
  const femu_rtdb_json_ordered_member_t *members;
  size_t count;
};

/* `render`: appends the text of `json` to `out`. False when memory ran out or the value nests too deep; `out` then
 * holds a part of the text. */
bool femu_rtdb_json_render(const femu_rtdb_json_t *json, femu_rtdb_json_style_t style, femu_rtdb_text_t *out);

/* `render_ordered`. */
bool femu_rtdb_json_render_ordered(const femu_rtdb_json_ordered_t *json, femu_rtdb_json_style_t style,
                                   femu_rtdb_text_t *out);

/* The longest text femu_rtdb_java_double writes, NUL included (`-1.2345678901234567E-300` is 24 bytes). */
#define FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES 32U

/* The most significant digits of a double's shortest form. */
#define FEMU_RTDB_JAVA_DOUBLE_MAX_DIGITS 17U

/* Whether Java writes a double whose decimal exponent is `exponent` (the value is d.ddd x 10^exponent) in plain
 * notation: magnitudes in [10^-3, 10^7). */
bool femu_rtdb_java_double_is_plain(int32_t exponent)
  _ensures(return == (exponent >= -3 && exponent <= 6));

/* The length of the text femu_rtdb_java_double_layout writes for `digit_count` digits and `exponent`, without the
 * sign. */
uint32_t femu_rtdb_java_double_length(uint32_t digit_count, int32_t exponent)
  _requires(digit_count >= 1 && digit_count <= 17 && exponent >= -400 && exponent <= 400)
  _ensures(return >= 3 && return <= 26);

/* The text `out[at..r)` of the digits `d[0..dc)` for the contracts of femu_rtdb_java_double_layout, in integers:
 * WHOLE, the point after the first `w` digits (padded with zeros) and at least one digit after it; FRACTION, `0.`,
 * `z` zeros and the digits; EXPONENT, the one to three digits of the magnitude `m`; SCIENTIFIC, `d.ddd`, `E`, a `-`
 * when `neg` and the magnitude; LAYOUT, the form Java picks for the exponent `x`. */
#define FEMU_RTDB_JD_WHOLE(out, d, dc, w, at, r) \
  (((_specint)dc <= w ==> ((_specint)r == at + w + 2 && out[at + w + 1] == 48)) && \
   ((_specint)dc > w ==> (_specint)r == at + (_specint)dc + 1) && out[at + w] == 46 && \
   _forall(_specint j, (j >= at && j < at + w && j < at + (_specint)dc) ==> out[j] == d[j - at]) && \
   _forall(_specint j, (j >= at + (_specint)dc && j < at + w) ==> out[j] == 48) && \
   _forall(_specint j, (j >= at + w + 1 && j <= at + (_specint)dc) ==> out[j] == d[j - at - 1]))
#define FEMU_RTDB_JD_FRACTION(out, d, dc, z, at, r) \
  ((_specint)r == at + 2 + z + (_specint)dc && out[at] == 48 && out[at + 1] == 46 && \
   _forall(_specint j, (j >= at + 2 && j < at + 2 + z) ==> out[j] == 48) && \
   _forall(_specint j, (j >= at + 2 + z && j < at + 2 + z + (_specint)dc) ==> out[j] == d[j - at - 2 - z]))
#define FEMU_RTDB_JD_EXPONENT(out, m, p, r) \
  ((m >= 100 ==> ((_specint)r == p + 3 && (_specint)out[p] == 48 + m / 100 && \
                  (_specint)out[p + 1] == 48 + m / 10 % 10 && (_specint)out[p + 2] == 48 + m % 10)) && \
   ((m >= 10 && m < 100) ==> ((_specint)r == p + 2 && (_specint)out[p] == 48 + m / 10 && \
                              (_specint)out[p + 1] == 48 + m % 10)) && \
   (m < 10 ==> ((_specint)r == p + 1 && (_specint)out[p] == 48 + m)))
#define FEMU_RTDB_JD_SCIENTIFIC(out, d, dc, neg, m, at, r) \
  (out[at] == d[0] && out[at + 1] == 46 && \
   ((_specint)dc == 1 ==> (out[at + 2] == 48 && out[at + 3] == 69 && \
                           (neg ==> (out[at + 4] == 45 && FEMU_RTDB_JD_EXPONENT(out, m, at + 5, r))) && \
                           (!neg ==> FEMU_RTDB_JD_EXPONENT(out, m, at + 4, r)))) && \
   ((_specint)dc > 1 ==> (_forall(_specint j, (j >= at + 2 && j <= at + (_specint)dc) ==> out[j] == d[j - at - 1]) && \
                          out[at + (_specint)dc + 1] == 69 && \
                          (neg ==> (out[at + (_specint)dc + 2] == 45 && \
                                    FEMU_RTDB_JD_EXPONENT(out, m, at + (_specint)dc + 3, r))) && \
                          (!neg ==> FEMU_RTDB_JD_EXPONENT(out, m, at + (_specint)dc + 2, r)))))
#define FEMU_RTDB_JD_LAYOUT(out, d, dc, x, at, r) \
  (((x >= 0 && x <= 6) ==> FEMU_RTDB_JD_WHOLE(out, d, dc, x + 1, at, r)) && \
   ((x >= -3 && x < 0) ==> FEMU_RTDB_JD_FRACTION(out, d, dc, (-x - 1), at, r)) && \
   ((x < -3 || x > 6) ==> \
    FEMU_RTDB_JD_SCIENTIFIC(out, d, dc, ((_specint)x < 0), ((_specint)x < 0 ? -x : x), at, r)))

/* The text of the double whose shortest digits are `digits` (`digit_count` of them, 1 to 17, no trailing zero unless
 * it is the only digit) and whose value is d.ddd x 10^exponent, as Java's `Double.toString` lays it out: plain
 * notation with a digit on each side of the point for magnitudes in [10^-3, 10^7), `d.dddE<exponent>` otherwise.
 * `out` holds FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES; the length written (NUL-terminated). */
size_t femu_rtdb_java_double_layout(bool negative, _array const char *digits, size_t digit_count, int32_t exponent,
                                    _array char *out)
  _requires(digits._length >= digit_count && digit_count >= 1 && digit_count <= 17)
  _requires(exponent >= -400 && exponent <= 400 && out._length == 32)
  _ensures(out._length == 32 && return < 32 && out[return] == 0)
  _ensures(negative ==> (out[0] == 45 && FEMU_RTDB_JD_LAYOUT(out, digits, digit_count, (_specint)exponent, 1, return)))
  _ensures(!negative ==> FEMU_RTDB_JD_LAYOUT(out, digits, digit_count, (_specint)exponent, 0, return));

/* `java_double`: a double as Java's `Double.toString` writes it: the shortest digits that read back to the same
 * double, laid out by femu_rtdb_java_double_layout; `NaN`, `Infinity` and `-Infinity` for the others. The length
 * written (NUL-terminated), 0 only when the C-locale conversion failed. */
size_t femu_rtdb_java_double(double value, char out[FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES]);

/* --- Answers from the tree --- */

/* `output_json`: the answer JSON for the node at `path` (`null` when absent), with dense integer-keyed children as
 * arrays in both formats. In the export format a node that carries its own priority stays an object, and the
 * priority of a leaf reads as a double (`5.0`), as the official emulator stores it. */
femu_rtdb_err_t femu_rtdb_json_output(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                      femu_rtdb_format_t format, femu_arena_t *arena, const femu_rtdb_json_t **out);

/* `wire_json`: the realtime protocol's JSON for the node at `path`: the export form without array conversion. */
femu_rtdb_err_t femu_rtdb_json_wire(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path, femu_arena_t *arena,
                                    const femu_rtdb_json_t **out);

/* `priority_at`: the answer for reading a `<location>/.priority` path: the priority of the location (a leaf's
 * numeric priority as a double), `null` when it has none. */
femu_rtdb_err_t femu_rtdb_json_priority_at(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                           femu_arena_t *arena, const femu_rtdb_json_t **out);

/* `written_priority_at`: the priority at a `<location>/.priority` path as it was written (an integer stays one). */
femu_rtdb_err_t femu_rtdb_json_written_priority_at(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                                   femu_arena_t *arena, const femu_rtdb_json_t **out);

/* `value_at`: the value a write to `path` reports in its events: femu_rtdb_json_wire, or for a `.priority` path
 * femu_rtdb_json_written_priority_at. */
femu_rtdb_err_t femu_rtdb_json_value_at(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                        femu_arena_t *arena, const femu_rtdb_json_t **out);

#endif
