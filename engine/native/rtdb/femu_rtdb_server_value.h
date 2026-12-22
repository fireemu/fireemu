#ifndef FEMU_RTDB_SERVER_VALUE_H
#define FEMU_RTDB_SERVER_VALUE_H

/* Server values: `{".sv": "timestamp"}` and `{".sv": {"increment": n}}` (fireemu-core-database/src/server_value.rs).
 *
 * This is the core of a placeholder, independent of the JSON representation: the caller describes the value of the
 * `.sv` member (femu_rtdb_sv_spec_t), checks the placeholder's sibling keys (femu_rtdb_sv_sibling_allowed), and
 * resolves it against the number stored at its location. The walk over a JSON value (`resolve`, `has_server_value`)
 * belongs to the tree. `timestamp` becomes the server time in milliseconds; `increment` adds its delta to the number
 * stored at the placeholder's location, or stands for the delta itself when that location holds no number. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_error.h"
#include "femu_rtdb_number.h"
#include "pal.h"

#define FEMU_RTDB_SERVER_VALUE_KEY ".sv"

typedef enum {
  FEMU_RTDB_JSON_NULL = 0,
  FEMU_RTDB_JSON_BOOL,
  FEMU_RTDB_JSON_NUMBER,
  FEMU_RTDB_JSON_STRING,
  FEMU_RTDB_JSON_ARRAY,
  FEMU_RTDB_JSON_OBJECT,
} femu_rtdb_json_kind_t;

/* The value of a `.sv` member as the caller's JSON shows it. */
typedef struct {
  femu_rtdb_json_kind_t kind;
  /* kind == FEMU_RTDB_JSON_STRING: its bytes. */
  const uint8_t *text;
  size_t text_len;
  /* kind == FEMU_RTDB_JSON_OBJECT: the number of members, and the member `increment` if it holds one. */
  size_t members;
  bool has_increment;
  femu_rtdb_json_kind_t increment_kind;
  femu_rtdb_number_t increment; /* when increment_kind == FEMU_RTDB_JSON_NUMBER */
} femu_rtdb_sv_spec_t;

typedef enum {
  FEMU_RTDB_SV_TIMESTAMP = 1,
  FEMU_RTDB_SV_INCREMENT,
} femu_rtdb_sv_kind_t;

typedef struct {
  femu_rtdb_sv_kind_t kind;
  femu_rtdb_number_t delta; /* FEMU_RTDB_SV_INCREMENT */
} femu_rtdb_sv_t;

/* The placeholder `spec` names: `"timestamp"`, or an object of exactly one member `increment` holding a number.
 * FEMU_RTDB_ERR_INVALID_SERVER_VALUE otherwise (`*out` untouched). */
femu_rtdb_err_t femu_rtdb_sv_parse(const femu_rtdb_sv_spec_t *spec, femu_rtdb_sv_t *out);

/* `is_placeholder`: whether femu_rtdb_sv_parse accepts `spec`. */
bool femu_rtdb_sv_is_placeholder(const femu_rtdb_sv_spec_t *spec);

/* The bytes of the array `key` (its whole length) spell `.sv` / `.priority`. */
#define FEMU_RTDB_SV_IS_SV(key) (key._length == 3 && key[0] == 46 && key[1] == 115 && key[2] == 118)
#define FEMU_RTDB_SV_IS_PRIORITY(key)                                                                         \
  (key._length == 9 && key[0] == 46 && key[1] == 112 && key[2] == 114 && key[3] == 105 && key[4] == 111 && key[5] == 114 && \
   key[6] == 105 && key[7] == 116 && key[8] == 121)

/* Whether `key` may stand beside `.sv` in a placeholder object: `.sv` itself or `.priority` (server_value.rs:38). A
 * NULL `key` is refused. */
bool femu_rtdb_sv_sibling_allowed(_array const uint8_t *key, size_t len)
  _requires(key._length == len)
  _ensures(return == (key != NULL && (FEMU_RTDB_SV_IS_SV(key) || FEMU_RTDB_SV_IS_PRIORITY(key))));

/* The value of `sv` where `existing` is the number stored at its location (NULL when it holds none, or holds
 * something other than a number). */
femu_rtdb_number_t femu_rtdb_sv_resolve(const femu_rtdb_sv_t *sv, const femu_rtdb_number_t *existing,
                                        int64_t now_millis);

#endif
