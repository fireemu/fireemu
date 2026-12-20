#ifndef FEMU_PS_NAME_H
#define FEMU_PS_NAME_H

/* Pub/Sub resource names (`fireemu_core_pubsub::name`, name.rs): project IDs, topic / subscription / snapshot IDs and
 * the full names `projects/{p}/topics/{t}` and `projects/{p}/subscriptions/{s}`.
 *
 * A resource ID is 3..=255 bytes, starts with an ASCII letter, is drawn from `[A-Za-z0-9._~%+-]` and does not start
 * with `goog`; that alphabet keeps NUL, control characters and `/` out of every name. A project ID is only checked
 * for emptiness, length (255 bytes), `/` and control characters (Unicode `Cc`). The views returned point into the
 * caller's bytes. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_ps_error.h"
#include "femu_slice.h"
#include "pal.h"

#define FEMU_PS_MIN_ID_LEN 3U
#define FEMU_PS_MAX_ID_LEN 255U
#define FEMU_PS_MAX_PROJECT_LEN 255U

/* The topic a subscription reports once its topic has been deleted (`DELETED_TOPIC`). */
#define FEMU_PS_DELETED_TOPIC "_deleted-topic_"

/* Verdicts of `femu_ps_id_shape` (plain integers so the PAL contracts can name them). */
typedef uint32_t femu_ps_id_shape_t;
#define FEMU_PS_ID_OK 0U
#define FEMU_PS_ID_BAD_LENGTH 1U
#define FEMU_PS_ID_BAD_FIRST 2U
#define FEMU_PS_ID_BAD_BYTE 3U
#define FEMU_PS_ID_RESERVED 4U

/* The alphabet after the leading letter: ASCII alphanumerics and `. _ ~ % + -`. */
#define FEMU_PS_ID_ALPHA(b) ((b >= 65 && b <= 90) || (b >= 97 && b <= 122))
#define FEMU_PS_ID_BYTE(b) (FEMU_PS_ID_ALPHA(b) || (b >= 48 && b <= 57) || b == 46 || b == 95 || b == 126 || b == 37 || b == 43 || b == 45)
#define FEMU_PS_ID_RESERVED_PREFIX(p, n) (n >= 4 && p[0] == 103 && p[1] == 111 && p[2] == 111 && p[3] == 103)
bool femu_ps_is_id_byte(uint8_t b)
  _ensures(return == FEMU_PS_ID_BYTE(b));

/* The verdict of `validate_resource_id` without its message; `*bad_at` is the first byte outside the alphabet for
 * FEMU_PS_ID_BAD_BYTE. */
femu_ps_id_shape_t femu_ps_id_shape(_array const uint8_t *id, size_t len, _out size_t *bad_at)
  _requires(id._length == len)
  _ensures(return <= 4 && (return == 1) == (len < 3 || len > 255))
  _ensures((return == 2) == (3 <= len && len <= 255 && !FEMU_PS_ID_ALPHA(id[0])))
  _ensures(return != 3 ==> *bad_at == 0)
  _ensures(return == 3 ==> 1 <= *bad_at && *bad_at < len && !FEMU_PS_ID_BYTE(id[*bad_at]))
  _ensures(return == 3 ==> _forall(size_t j, 1 <= j && j < *bad_at ==> FEMU_PS_ID_BYTE(id[j])))
  _ensures((return == 0 || return == 4) ==> _forall(size_t j, 1 <= j && j < len ==> FEMU_PS_ID_BYTE(id[j])))
  _ensures((return == 0 || return == 4) ==> (return == 4) == FEMU_PS_ID_RESERVED_PREFIX(id, len));

/* `validate_project`: empty, longer than 255 bytes, `/`, or a control character (reported at its byte offset). */
bool femu_ps_validate_project(femu_slice_t project, femu_ps_error_t *err);

/* `validate_resource_id(id, kind)`; `kind` is the word used in the diagnostics ("topic", "subscription",
 * "snapshot", ...). */
bool femu_ps_validate_resource_id(femu_slice_t id, const char *kind, femu_ps_error_t *err);

/* A parsed full name. For the deleted-topic sentinel the project is empty and `deleted_sentinel` is set. */
typedef struct {
  femu_slice_t project;
  femu_slice_t id;
  bool deleted_sentinel;
} femu_ps_name_t;

/* Splits `projects/{a}/{collection}/{b}` into its two parts, requiring exactly that shape (non-empty parts, no `/`
 * in `b`). `collection` is a C string such as "topics" or "snapshots". */
bool femu_ps_name_split(femu_slice_t full, const char *collection, femu_slice_t *project, femu_slice_t *id);

/* `TopicName::parse`: the sentinel `_deleted-topic_` verbatim, else a valid `projects/{p}/topics/{t}`. */
bool femu_ps_topic_name_parse(femu_slice_t full, femu_ps_name_t *out, femu_ps_error_t *err);
/* `SubscriptionName::parse`. */
bool femu_ps_subscription_name_parse(femu_slice_t full, femu_ps_name_t *out, femu_ps_error_t *err);
/* `TopicName::new` / `SubscriptionName::new`: validates the parts; a refusal names the full name they would form. */
bool femu_ps_topic_name_new(femu_slice_t project, femu_slice_t topic, femu_ps_name_t *out, femu_ps_error_t *err);
bool femu_ps_subscription_name_new(femu_slice_t project, femu_slice_t subscription, femu_ps_name_t *out,
                                   femu_ps_error_t *err);

/* The canonical full name (`to_full`) into `out` (NUL-terminated). `collection` is "topics" or "subscriptions"; a
 * deleted sentinel writes `_deleted-topic_`. Returns the length, or 0 when `cap` is too small. */
size_t femu_ps_name_format(const femu_ps_name_t *name, const char *collection, char *out, size_t cap);

/* `invalid_resource_name(full)`: "Invalid resource name given (name=...). Refer to ...". */
bool femu_ps_fail_invalid_resource_name(femu_ps_error_t *err, femu_slice_t full);

#endif
