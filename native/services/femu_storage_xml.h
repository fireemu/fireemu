#ifndef FEMU_STORAGE_XML_H
#define FEMU_STORAGE_XML_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_slice.h"
#include "femu_storage_config.h"

/* The checks the strict profile makes on an XML API request that carries its own authorization in the query (reference
 * `crates/fireemu-adapter-http/src/storage_xml.rs` `check_signed_url` and its neighbours, `storage_signature.rs`
 * `verify_v4`). Nothing here formats key material; a verdict carries only the canonical request and the string to
 * sign, both of which the client already holds. */

/* `storage_xml.rs` `MAX_SIGNED_URL_SECONDS` and `SIGNED_DATE_IN_THE_FUTURE`. */
#define FEMU_STORAGE_MAX_SIGNED_URL_SECONDS 604800ULL
#define FEMU_STORAGE_SIGNED_DATE_IN_THE_FUTURE "X-Goog-Date is more than 15 minutes in the future."

/* Every decoded `(name, value)` of a query in order, repeats included (`query_occurrences`: `+` is a space, a malformed
 * escape leaves the text as it was). */
typedef struct {
  femu_slice_t *names;
  femu_slice_t *values;
  size_t count;
} femu_st_query_t;

bool femu_storage_query_occurrences(femu_slice_t query, femu_arena_t *arena, femu_st_query_t *out);

/* `SignedUrl`. */
typedef enum {
  FEMU_ST_SIGNED_ABSENT = 0,
  FEMU_ST_SIGNED_VALID,
  FEMU_ST_SIGNED_EXPIRED,
  FEMU_ST_SIGNED_INVALID
} femu_st_signed_url_t;

/* `check_signed_url` at `now_unix` seconds; `*details` names the refusal of an `INVALID` URL. Names are matched
 * case-insensitively and the last occurrence of a name counts (the strict profile refuses conflicting repeats first,
 * see `femu_storage_conflicting_signing_parameter`). */
femu_st_signed_url_t femu_storage_check_signed_url(const femu_st_query_t *q, int64_t now_unix, const char **details);

/* `v4_signature_missing`: every V4 signing parameter but the signature. */
bool femu_storage_v4_signature_missing(const femu_st_query_t *q);

/* `conflicting_signing_parameter`: `x-goog-date`, `x-goog-expires` or `expires` given twice with different values. */
bool femu_storage_conflicting_signing_parameter(const femu_st_query_t *q);

/* `v4_expiry_details`: production's sentence for an expired V4 URL, or an empty slice when the date or lifetime cannot
 * be read. */
femu_slice_t femu_storage_v4_expiry_details(const femu_st_query_t *q, femu_arena_t *arena);

/* `parse_v4_date`: `YYYYMMDDTHHMMSSZ` as Unix seconds. */
bool femu_storage_parse_v4_date(femu_slice_t text, int64_t *out_unix);

/* The headers a V4 signature sees, by lower-case name (`StorageRequest.headers` plus `host`): `present` is false for
 * a header the request does not carry; a repeated forwarded header reads as empty. */
typedef bool (*femu_st_header_fn)(void *ctx, femu_slice_t lower_name, femu_slice_t *out_value);

typedef enum { FEMU_ST_VERDICT_NOT_V4 = 0, FEMU_ST_VERDICT_VALID, FEMU_ST_VERDICT_MISMATCH } femu_st_verdict_t;

/* `verify_v4`: with no key registered, or no `X-Goog-Signature`, `NOT_V4`. A `MISMATCH` fills `string_to_sign` and
 * `canonical_request` (empty when the query itself does not read). */
femu_st_verdict_t femu_storage_verify_v4(const femu_storage_settings_t *keys,
                                         femu_slice_t method,
                                         femu_slice_t path_raw,
                                         femu_slice_t query_raw,
                                         femu_st_header_fn header,
                                         void *header_ctx,
                                         femu_arena_t *arena,
                                         femu_slice_t *string_to_sign,
                                         femu_slice_t *canonical_request);

/* Check the final field of a successfully verified canonical request against the decoded body. */
bool femu_storage_v4_body_matches(femu_slice_t canonical, femu_slice_t body);

/* `host_without_port`: an IPv6 literal keeps its brackets. */
femu_slice_t femu_storage_host_without_port(femu_slice_t host);

#ifdef FEMU_TEST_ALLOC_COUNTERS
void femu_test_xml_escape_fail_at(size_t index);
#endif

/* XML text escaping (`xml_escape`: `&`, `<`, `>`). */
femu_slice_t femu_storage_xml_escape(femu_slice_t text, femu_arena_t *arena);

/* Host wall time for `daemon.callerTimes: "clockOrWall"` (Unix nanoseconds); tests replace it to stay deterministic. */
extern int64_t (*femu_storage_wall_nanos)(void);

#endif
