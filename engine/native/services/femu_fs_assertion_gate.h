#ifndef FEMU_FS_ASSERTION_GATE_H
#define FEMU_FS_ASSERTION_GATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_FS_ASSERTION_AUTH_ERROR "{\"error\":{\"code\":401,\"status\":\"UNAUTHENTICATED\",\"message\":\"Invalid Firestore assertion token\"}}"
#define FEMU_FS_ASSERTION_ERROR \
  "Firestore assertion port or token is read-only and non-transactional. Explain and streaming writes are unsupported. " \
  "For writes or deletes, use the regular FIRESTORE_EMULATOR_HOST client (for example, db.doc(ref.path))."

/* 0: ordinary request, 1: assertion read, 2: invalid credentials. A supplied
 * credential is mandatory to validate even on the dedicated listener. */
static inline uint32_t femu_fs_assertion_mode(bool port, bool worker, bool exact, size_t count, bool matches)
  _ensures(return == (count == 0 ? (port && !worker ? 1 : 0) :
                      count == 1 && matches && !worker && !exact ? 1 : 2))
{
  if (count == 0U) return port && !worker ? 1U : 0U;
  if (worker || exact || count != 1U || !matches) return 2U;
  return 1U;
}

/* 0 keeps the generation, 1 expires port reads only, 2 also rotates the token. */
static inline uint32_t femu_fs_assertion_restart(bool requested, bool clone, bool firestore, bool exact, bool authorized, bool port)
  _ensures(return == (requested && clone && firestore && authorized ? (exact ? (port ? 1 : 0) : 2) : 0))
{
  if (!requested || !clone || !firestore || !authorized) return 0U;
  if (!exact) return 2U;
  return port ? 1U : 0U;
}

/* Pending requests still receive an authentication error when DATA arrives. */
static inline bool femu_fs_assertion_cancel(bool active, bool assertion, bool queued, uint64_t admitted, uint64_t current)
  _ensures(return == (active && assertion && queued && admitted != current))
{
  return active && assertion && queued && admitted != current;
}

/* An unread headers field can change the mode. Its key starts with h or a percent escape.
 * Carry the field boundary across reads without retaining the discarded body. */
#define FEMU_FS_POSSIBLE_HEADERS(s, i, first) (((i) == 0 ? (first) : s[i - 1] == 38) && (s[i] == 104 || s[i] == 37))
static inline size_t femu_fs_assertion_form(_array const uint8_t *s, size_t len, bool first)
  _requires(len <= s._length)
  _ensures(return <= len)
  _ensures(return < len ==> FEMU_FS_POSSIBLE_HEADERS(s, return, first))
  _ensures(_forall(size_t j, j < return ==> !FEMU_FS_POSSIBLE_HEADERS(s, j, first)))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> !FEMU_FS_POSSIBLE_HEADERS(s, j, first)))
    _decreases(len - i)
  {
    if (FEMU_FS_POSSIBLE_HEADERS(s, i, first)) return i;
    ++i;
  }
  return len;
}
#undef FEMU_FS_POSSIBLE_HEADERS

/* A restart cannot finish before the new worker has reported readiness. */
static inline bool femu_fs_assertion_wait(bool requested, bool restart)
  _ensures(return == (requested || restart))
{
  return requested || restart;
}

/* An assertion listener never shares the Storage upload budget. */
static inline bool femu_fs_assertion_shared_storage(bool control, bool functions, bool assertion, bool disabled)
  _ensures(return == !(control || functions || assertion || disabled))
{
  return !control && !functions && !assertion && !disabled;
}

/* Write only admits one empty handshake. A malformed request also fails closed. */
static inline bool femu_fs_assertion_handshake(bool handshaken, bool decoded, bool writes)
  _ensures(return == (!handshaken && decoded && !writes))
{
  return !handshaken && decoded && !writes;
}

/* Streaming routes handle Listen and the read-only Write handshake separately. */
static inline bool femu_fs_assertion_route(bool assertion, bool read, bool streaming)
  _ensures(return == (!assertion || read || streaming))
{
  return !assertion || read || streaming;
}

static inline bool femu_fs_assertion_sid(bool session, bool request, bool listen)
  _ensures(return == (session == request))
{
  (void)listen;
  return session == request;
}

static inline bool femu_fs_assertion_listen(bool assertion, bool worker)
  _ensures(return == (assertion && !worker))
{
  return assertion && !worker;
}

/* Zero rejects every unrecognized operation. The six IDs also select the protobuf field policy below. */
static inline uint32_t femu_fs_assertion_rpc(bool get, bool batch, bool list, bool ids, bool query, bool aggregate)
  _ensures(return == (get ? 1 : batch ? 2 : list ? 3 : ids ? 4 : query ? 5 : aggregate ? 6 : 0))
{
  if (get) return 1U;
  if (batch) return 2U;
  if (list) return 3U;
  if (ids) return 4U;
  if (query) return 5U;
  return aggregate ? 6U : 0U;
}

/* Preflight without a requested method may match either read verb. */
static inline bool femu_fs_assertion_method(bool options, bool supplied, bool requested, bool actual)
  _ensures(return == ((options && (!supplied || requested)) || (!options && actual)))
{
  return options ? !supplied || requested : actual;
}

/* The route must be rooted at the decoded v1 documents resource. BatchGet has no document parent. */
static inline bool femu_fs_assertion_rest(size_t segments, bool documents, bool get, bool post, bool plain,
                                          bool batch, bool ids, bool query, bool aggregate)
  _ensures(return == (documents && segments >= 6 &&
                      ((get && plain && segments > 6) || (post && ((batch && segments == 6) || ids || query || aggregate)))))
{
  if (!documents || segments < 6U) return false;
  return (get && plain && segments > 6U) || (post && ((batch && segments == 6U) || ids || query || aggregate));
}

/* Reject the presence of any selector, even an empty one superseded by another oneof member. */
static inline bool femu_fs_assertion_field(uint32_t rpc, uint32_t field)
  _requires(rpc > 0 && rpc <= 6)
  _ensures(return == !((rpc == 1 && field == 3) || (rpc == 2 && (field == 4 || field == 5)) ||
                       (rpc == 3 && field == 8) || (rpc == 5 && (field == 5 || field == 6 || field == 10)) ||
                       (rpc == 6 && (field == 4 || field == 5 || field == 8))))
{
  if (rpc == 1U) return field != 3U;
  if (rpc == 2U) return field != 4U && field != 5U;
  if (rpc == 3U) return field != 8U;
  if (rpc == 5U) return field != 5U && field != 6U && field != 10U;
  if (rpc == 6U) return field != 4U && field != 5U && field != 8U;
  return true;
}

static inline bool femu_fs_assertion_read(bool allowed, bool transaction, bool new_transaction, bool explain)
  _ensures(return == (allowed && !transaction && !new_transaction && !explain))
{
  return allowed && !transaction && !new_transaction && !explain;
}

/* 0: ordinary policy, 1: suppress reporting, 2: suppress reporting and refusal, 3: refuse Explain. */
static inline uint32_t femu_fs_assertion_index(bool assertion, bool worker, bool explain, bool strict, bool refuse)
  _ensures(return == (!assertion || worker ? 0 : explain ? 3 : strict && refuse ? 2 : 1))
{
  if (!assertion || worker) return 0U;
  if (explain) return 3U;
  return strict && refuse ? 2U : 1U;
}

/* Oversized HTTP/1 request route: 1 WebChannel discard, 2 HTTP 401 unauthorized,
 * 3 control/functions/auth 413 JSON, 4 Storage rules 413 text, 5 Storage upload 413 JSON, 0 Firestore HTTP discard. */
static inline uint32_t femu_fs_assertion_wc_oversized(bool is_wc_head, uint32_t mode, bool is_control,
                                                      bool is_functions_port, bool is_auth_max,
                                                      bool is_st_set_rules, bool is_st_head)
  _ensures(return == (is_wc_head && mode == 0 ? 1 :
                      is_wc_head && mode == 2 ? 2 :
                      is_control || is_functions_port || is_auth_max ? 3 :
                      is_st_set_rules ? 4 :
                      is_st_head ? 5 : 0))
{
  if (is_wc_head && mode == 0U) return 1U;
  if (is_wc_head && mode == 2U) return 2U;
  if (is_control || is_functions_port || is_auth_max) return 3U;
  if (is_st_set_rules) return 4U;
  if (is_st_head) return 5U;
  return 0U;
}

#define FEMU_FS_ASSERTION_MATCH(slice, literal) femu_slice_eq((slice), femu_slice_from_cstr(literal))
#define FEMU_FS_ASSERTION_GRPC(path) femu_fs_assertion_rpc( \
    FEMU_FS_ASSERTION_MATCH(path, "/google.firestore.v1.Firestore/GetDocument"), \
    FEMU_FS_ASSERTION_MATCH(path, "/google.firestore.v1.Firestore/BatchGetDocuments"), \
    FEMU_FS_ASSERTION_MATCH(path, "/google.firestore.v1.Firestore/ListDocuments"), \
    FEMU_FS_ASSERTION_MATCH(path, "/google.firestore.v1.Firestore/ListCollectionIds"), \
    FEMU_FS_ASSERTION_MATCH(path, "/google.firestore.v1.Firestore/RunQuery"), \
    FEMU_FS_ASSERTION_MATCH(path, "/google.firestore.v1.Firestore/RunAggregationQuery"))

#define FEMU_FS_ASSERTION_REST_METHODS(rp, get, post) femu_fs_assertion_rest((rp).segment_count, \
    (rp).segment_count >= 6U && FEMU_FS_ASSERTION_MATCH((rp).segments[0], "v1") && \
    FEMU_FS_ASSERTION_MATCH((rp).segments[1], "projects") && FEMU_FS_ASSERTION_MATCH((rp).segments[3], "databases") && \
    FEMU_FS_ASSERTION_MATCH((rp).segments[5], "documents"), \
    (get), (post), \
    (rp).custom_method.len == 0U, FEMU_FS_ASSERTION_MATCH((rp).custom_method, "batchGet"), \
    FEMU_FS_ASSERTION_MATCH((rp).custom_method, "listCollectionIds"), FEMU_FS_ASSERTION_MATCH((rp).custom_method, "runQuery"), \
    FEMU_FS_ASSERTION_MATCH((rp).custom_method, "runAggregationQuery"))

#define FEMU_FS_ASSERTION_REST(req, rp) FEMU_FS_ASSERTION_REST_METHODS(rp, \
    FEMU_FS_ASSERTION_MATCH((req)->method, "GET"), FEMU_FS_ASSERTION_MATCH((req)->method, "POST"))

#endif
