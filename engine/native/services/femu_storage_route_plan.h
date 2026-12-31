#ifndef FEMU_STORAGE_ROUTE_PLAN_H
#define FEMU_STORAGE_ROUTE_PLAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The method codes are those of femu_storage_method_code. The first three raw segments, before any
 * percent decoding, reserve API paths. A download prefix is reserved only for DELETE. */
static inline bool femu_storage_reserved_prefix(size_t count, bool internal, bool storage, bool storage_tail,
                                                bool upload, bool download, bool deleting)
  _ensures(return == ((count >= 1 && internal) || (count >= 2 && storage) ||
                     (count >= 3 && storage_tail && (upload || (download && deleting)))))
{
  if (count > 0U && internal) return true;
  if (count > 1U && storage) return true;
  return count > 2U && storage_tail && (upload || (download && deleting));
}

/* Reserved PUT and DELETE requests stop here (1). Inspect a possible multipart query (2) before XML fallback (0). */
static inline uint32_t femu_storage_fallback_kind(uint32_t method, size_t count, size_t query, bool reserved)
  _ensures(return == (((method == 5 || method == 3) && reserved) ? 1 : (count > 0 && method != 5 && query > 0) ? 2 : 0))
{
  if ((method == 5U || method == 3U) && reserved) return 1U;
  if (count == 0U || method == 5U || query == 0U) return 0U;
  return 2U;
}

static inline bool femu_storage_token_retry(bool create_only, size_t length, bool equal)
  _ensures(return == (create_only && length > 0 && equal))
{
  return create_only && length != 0U && equal;
}

/* GET (1), PUT or resumable POST (2), strict DELETE (3) require a nonempty remainder. Only form POST (4) ignores trailing empty components. */
static inline uint32_t femu_storage_xml_target(uint32_t method, bool strict, size_t count, size_t tail, size_t trimmed, bool start)
  _ensures(return == (method == 4 && trimmed == 1 ? 4 : count < 2 || tail == 0 ? 0 :
                      method == 1 ? 1 : method == 5 || (method == 4 && strict && start) ? 2 : method == 3 && strict ? 3 : 0))
{
  if (count >= 2U && tail != 0U) {
    if (method == 1U) return 1U;
    if (method == 5U || (method == 4U && trimmed != 1U && strict && start)) return 2U;
    if (method == 3U && strict) return 3U;
  }
  return method == 4U && trimmed == 1U ? 4U : 0U;
}

/* Return the resource segment count starting at the bucket marker b. The canonical spelling begins with storage/v1. */
static inline size_t femu_storage_resource_base(size_t count, bool canonical, bool abbreviated, _out size_t *base)
  _ensures(*base == (canonical && count >= 3 ? 2 : 0))
  _ensures(*base == 2 ==> ((_specint)return + 2 == count && return > 0))
  _ensures(*base == 0 ==> return == (abbreviated ? count : 0))
  _ensures((_specint)*base + return <= count)
{
  if (canonical && count >= 3U) {
    *base = 2U;
    return count - 2U;
  }
  *base = 0U;
  return abbreviated ? count : 0U;
}

/* The slashes to drop from a path that starts with `slashes` of them, so that one is left: a client whose base URL ends in
 * a slash sends `//storage/v1/...`. Only a JSON API path (`api`) is read that way. */
static inline size_t femu_storage_surplus_slashes(size_t slashes, bool api)
  _ensures((_specint)return == (api && slashes > 1 ? (_specint)slashes - 1 : 0))
  _ensures(return <= slashes)
{
  return api && slashes > 1U ? slashes - 1U : 0U;
}

/* Ordinary object (1), copy or rewrite (2), ACL collection (3), one ACL entry (4), or a move within the
 * bucket (5). */
static inline uint32_t femu_storage_object_route(uint32_t method, size_t extra, bool copying, bool moving, bool acl)
  _ensures(return == (extra == 0 && (method == 1 || method == 2 || method == 3 || method == 5) ? 1 :
                      extra == 5 && method == 4 && copying ? 2 :
                      extra == 3 && method == 4 && moving ? 5 :
                      extra == 1 && acl && (method == 4 || method == 1) ? 3 :
                      extra == 2 && acl && (method == 1 || method == 2 || method == 3 || method == 5) ? 4 : 0))
{
  if (extra == 0U && ((method >= 1U && method <= 3U) || method == 5U)) return 1U;
  if (extra == 5U && method == 4U && copying) return 2U;
  if (extra == 3U && method == 4U && moving) return 5U;
  if (!acl) return 0U;
  if (extra == 1U && (method == 4U || method == 1U)) return 3U;
  if (extra == 2U && ((method >= 1U && method <= 3U) || method == 5U)) return 4U;
  return 0U;
}

/* Firebase list (1), collection POST (2), object GET (3), DELETE (4), PATCH (5) or object POST (6).
 * A PUT override may patch only a named object. */
static inline uint32_t femu_storage_fb_route(uint32_t method, bool named, bool override_patch)
  _ensures(!named ==> return == (method == 1 ? 1 : (method == 4 || method == 5) ? 2 : 0))
  _ensures(named ==> return == (method == 1 ? 3 : method == 3 ? 4 : (method == 2 || (method == 5 && override_patch)) ? 5 :
                               (method == 4 || method == 5) ? 6 : 0))
{
  if (method == 1U) return named ? 3U : 1U;
  if (named && method == 3U) return 4U;
  if (named && (method == 2U || (method == 5U && override_patch))) return 5U;
  if (method == 4U || method == 5U) return named ? 6U : 2U;
  return 0U;
}

/* A download names the object after the six-segment collection path. An upload names the collection itself. */
static inline uint32_t femu_storage_transfer_route(uint32_t method, size_t count, bool download, bool upload, bool collection)
  _ensures(return == (collection && count == 7 && method == 1 && download ? 1 :
                      collection && count == 6 && (method == 3 || method == 4 || method == 5) && upload ? 2 : 0))
{
  if (!collection) return 0U;
  if (count == 7U && download && method == 1U) return 1U;
  if (count == 6U && upload && method >= 3U && method <= 5U) return 2U;
  return 0U;
}

/* Eligibility to look up an existing session. A token-management request cannot continue an upload. */
static inline bool femu_storage_continuation(uint32_t method, bool json, bool command, bool start, bool create_token, bool delete_token)
  _ensures(return == (json ? (method == 5 || method == 3) :
                      (method == 4 || method == 5) && command && !start && !create_token && !delete_token))
{
  if (json) return method == 5U || method == 3U;
  if (method != 4U && method != 5U) return false;
  return command && !start && !create_token && !delete_token;
}

/* Under strict, the short bucket spelling belongs to the JSON bucket handler. The emulator treats GET as XML. */
static inline uint32_t femu_storage_app_route(uint32_t route, bool strict, uint32_t method, _out bool *gcs, _out bool *object)
  _ensures(return == (route == 7 ? (strict ? 6 : method == 1 ? 13 : 0) : route))
  _ensures(*gcs == (return != 1 && return != 2 && return != 3))
  _ensures(*object == (return == 3))
{
  uint32_t selected = route;
  if (selected == 7U) selected = strict ? 6U : method == 1U ? 13U : 0U;
  *gcs = selected != 1U && selected != 2U && selected != 3U;
  *object = selected == 3U;
  return selected;
}

static inline bool femu_storage_request_shape(bool read, bool has_alt, bool media, bool firebase, bool token,
                                              bool user_header, _out bool *user_read)
  _ensures(return == (read && has_alt && media))
  _ensures(*user_read == (read && firebase && (token || user_header)))
{
  *user_read = read && firebase && (token || user_header);
  return read && has_alt && media;
}

/* The strict bucket gate checks one name or both copy endpoints. An existing session skips this gate. */
static inline size_t femu_storage_gate_count(bool strict, uint32_t surface, bool continuation, size_t destination)
  _ensures(return <= 2)
  _ensures(return == (!strict || surface == 0 || continuation ? 0 : destination > 0 ? 2 : 1))
{
  if (!strict || surface == 0U || continuation) return 0U;
  return destination > 0U ? 2U : 1U;
}

/* Firebase (1), JSON (2), HTML missing-media error (3), or XML (4). */
static inline uint32_t femu_storage_bucket_answer(uint32_t surface, bool invalid, bool media)
  _ensures(return == (surface == 1 ? 1 : surface != 2 ? 4 : (!invalid && media) ? 3 : 2))
{
  if (surface == 1U) return 1U;
  if (surface != 2U) return 4U;
  return !invalid && media ? 3U : 2U;
}

/* Decide which phase may inspect a bucket. The handlers deal with malformed store names. Check production
 * naming rules (1) before the undeclared-bucket policy (2 refuse or 3 record a successful write). */
static inline uint32_t femu_storage_bucket_action(bool acceptable, bool violation, bool refuse, bool warn, bool writes)
  _ensures(return == (!acceptable ? 0 : violation ? 1 : refuse ? 2 : warn && writes ? 3 : 0))
{
  if (!acceptable) return 0U;
  if (violation) return 1U;
  if (refuse) return 2U;
  return warn && writes ? 3U : 0U;
}

static inline uint32_t femu_storage_name_fault(bool bucket, bool named, bool object)
  _ensures(return == (bucket ? 1 : (named && object) ? 2 : 0))
{
  if (bucket) return 1U;
  return named && object ? 2U : 0U;
}

/* A line break takes priority over a too-long, otherwise well-formed object name. */
static inline uint32_t femu_storage_upload_fault(bool lf, bool cr, bool utf8, size_t units)
  _ensures(return == (lf || cr ? 1 : utf8 && units > 1024 ? 2 : 0))
{
  if (lf || cr) return 1U;
  return utf8 && units > 1024U ? 2U : 0U;
}

/* Only one authorization header may establish an owner. A download token is relevant only for a Firebase object GET. */
static inline bool femu_storage_app_evidence(size_t count, bool owner, bool object, bool get, _out bool *probe)
  _ensures(return == (count == 1 && owner))
  _ensures(*probe == (object && get))
{
  *probe = object && get;
  return count == 1U && owner;
}

static inline uint32_t femu_storage_fault_reply(uint32_t status, bool gcs)
  _ensures(return == (status == 0 ? 0 : gcs ? 2 : 1))
{
  if (status == 0U) return 0U;
  return gcs ? 2U : 1U;
}

/* Credential failure (1) precedes App Check or bucket refusal (2). Only the admitted JSON path (3)
 * sets the owner bit directly. Other admitted requests resolve a Firebase principal (4). */
static inline uint32_t femu_storage_principal_path(bool gcs, bool refused, bool app, bool bucket)
  _ensures(return == (gcs && refused ? 1 : (!app || !bucket) ? 2 : gcs ? 3 : 4))
{
  if (gcs && refused) return 1U;
  if (!app || !bucket) return 2U;
  return gcs ? 3U : 4U;
}

static inline uint32_t femu_storage_bearer_check(bool strict, bool owner, bool present, bool bearer, bool patch, bool v1, bool gcs)
  _ensures(return == (!strict || owner || !present || !bearer ? 0 : (patch && v1 && gcs) ? 1 : 2))
{
  if (!strict || owner || !present || !bearer) return 0U;
  if (patch && v1 && gcs) return 1U;
  return 2U;
}

/* Return the token offset for either accepted, case-sensitive authorization scheme, or zero for an unknown scheme. */
#define FEMU_ST_BEARER(s,n) ((n) >= 7 && (s)[0] == 66 && (s)[1] == 101 && (s)[2] == 97 && (s)[3] == 114 && (s)[4] == 101 && (s)[5] == 114 && (s)[6] == 32)
#define FEMU_ST_FIREBASE(s,n) ((n) >= 9 && (s)[0] == 70 && (s)[1] == 105 && (s)[2] == 114 && (s)[3] == 101 && (s)[4] == 98 && (s)[5] == 97 && (s)[6] == 115 && (s)[7] == 101 && (s)[8] == 32)
static inline size_t femu_storage_auth_prefix(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (FEMU_ST_BEARER(s, len) ? 7 : FEMU_ST_FIREBASE(s, len) ? 9 : 0))
  _ensures(return <= len)
{
  if (len >= 7U && s[0] == 'B' && s[1] == 'e' && s[2] == 'a' && s[3] == 'r' && s[4] == 'e' && s[5] == 'r' && s[6] == ' ') return 7U;
  if (len >= 9U && s[0] == 'F' && s[1] == 'i' && s[2] == 'r' && s[3] == 'e' && s[4] == 'b' && s[5] == 'a' && s[6] == 's' && s[7] == 'e' && s[8] == ' ') return 9U;
  return 0U;
}
#undef FEMU_ST_BEARER
#undef FEMU_ST_FIREBASE

/* Path 0 uses the configured verifier. The alternate path checks a mock tenant (1) in emulator mode only. */
static inline uint32_t femu_storage_token_path(bool signs, bool strict, bool allow_unsigned, size_t length)
  _ensures(return == (signs || ((strict || !allow_unsigned) && length <= 8192) ? 0 : strict ? 2 : 1))
{
  if (signs) return 0U;
  if ((strict || !allow_unsigned) && length <= 8192U) return 0U;
  return strict ? 2U : 1U;
}

/* What a mock token does after the tenant route: 0 it is read as the mock user, 1 it is refused, 2 it is verified against
 * its own project, which only a refused token of another project is while cross-project tokens are allowed. */
static inline uint32_t femu_storage_mock_route(bool routed, bool allow_cross, bool other_project)
  _ensures(return == (routed ? 0 : allow_cross && other_project ? 2 : 1))
{
  if (routed) return 0U;
  return allow_cross && other_project ? 2U : 1U;
}

/* Anonymous fallback after a decoding/signature failure follows the recorded nonempty Firebase `/v0` behavior
 * (`spec/compatibility/observations/2026-12-28-storage-v0-invalid-token-rules.json`): production evaluates
 * Security Rules with `request.auth == null` (200 on public read, 403 Permission denied on deny). */
static inline bool femu_storage_anonymous(bool strict, bool firebase, size_t len)
  _ensures(return == (!strict || (firebase && len > 0)))
{
  if (!strict) return true;
  return firebase && len != 0U;
}

/* A successful verdict (1) needs no fallback. Only an unsigned session opting in can inspect an SDK mock (2). */
static inline uint32_t femu_storage_claim_source(bool verified, bool signs, bool allow_unsigned)
  _ensures(return == (verified ? 1 : (!signs && allow_unsigned) ? 2 : 0))
{
  if (verified) return 1U;
  return !signs && allow_unsigned ? 2U : 0U;
}

/* An empty subject string is distinct from a missing subject. Unverified emulator claims also need a nonempty audience. */
static inline bool femu_storage_claim_fields(bool require_audience, bool audience, size_t length, bool subject, bool allocated)
  _ensures(return == (subject && allocated && (!require_audience || (audience && length > 0))))
{
  if (!subject || !allocated) return false;
  return !require_audience || (audience && length > 0U);
}

/* Missing rules are open for demo projects in the emulator profile only. */
static inline uint32_t femu_storage_default_rules(bool strict, bool demo)
  _ensures(return == (strict ? 400 : demo ? 0 : 403))
{
  if (strict) return 400U;
  return demo ? 0U : 403U;
}

static inline uint32_t femu_storage_list_target(size_t len, bool slash)
  _ensures(return == (slash ? 1 : len == 0 ? 2 : 3))
{
  if (slash) return 1U;
  return len == 0U ? 2U : 3U;
}

/* The strict profile has a single denial, while the emulator distinguishes read, list and write. */
static inline uint32_t femu_storage_denial_kind(bool strict, bool get, bool list)
  _ensures(return == (strict ? 0 : list ? 2 : get ? 1 : 3))
{
  if (strict) return 0U;
  if (list) return 2U;
  return get ? 1U : 3U;
}

/* Nested rule data uses an extra value slot and maps also need a parallel key array. The caller passes the
 * maximum number of entries of each type representable in one allocation. */
static inline size_t femu_storage_claim_slots(size_t count, size_t values, size_t keys)
  _ensures((return == 0) == (count >= values || count >= keys))
  _ensures(return != 0 ==> (_specint)return == (_specint)count + 1)
  _ensures(return <= values && return <= keys)
{
  if (count >= values || count >= keys) return 0U;
  return count + 1U;
}

#endif
