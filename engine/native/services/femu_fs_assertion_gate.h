#ifndef FEMU_FS_ASSERTION_GATE_H
#define FEMU_FS_ASSERTION_GATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_FS_ASSERTION_ERROR "Firestore assertion port is read-only and non-transactional. Explain and streaming writes or listeners are unsupported."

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

#define FEMU_FS_ASSERTION_MATCH(slice, literal) femu_slice_eq((slice), femu_slice_from_cstr(literal))
#define FEMU_FS_ASSERTION_GRPC(path) femu_fs_assertion_rpc( \
    FEMU_FS_ASSERTION_MATCH(path, "/google.firestore.v1.Firestore/GetDocument"), \
    FEMU_FS_ASSERTION_MATCH(path, "/google.firestore.v1.Firestore/BatchGetDocuments"), \
    FEMU_FS_ASSERTION_MATCH(path, "/google.firestore.v1.Firestore/ListDocuments"), \
    FEMU_FS_ASSERTION_MATCH(path, "/google.firestore.v1.Firestore/ListCollectionIds"), \
    FEMU_FS_ASSERTION_MATCH(path, "/google.firestore.v1.Firestore/RunQuery"), \
    FEMU_FS_ASSERTION_MATCH(path, "/google.firestore.v1.Firestore/RunAggregationQuery"))

#define FEMU_FS_ASSERTION_REST(req, rp) femu_fs_assertion_rest((rp).segment_count, \
    (rp).segment_count >= 6U && FEMU_FS_ASSERTION_MATCH((rp).segments[0], "v1") && \
    FEMU_FS_ASSERTION_MATCH((rp).segments[1], "projects") && FEMU_FS_ASSERTION_MATCH((rp).segments[3], "databases") && \
    FEMU_FS_ASSERTION_MATCH((rp).segments[5], "documents"), \
    FEMU_FS_ASSERTION_MATCH((req)->method, "GET"), FEMU_FS_ASSERTION_MATCH((req)->method, "POST"), \
    (rp).custom_method.len == 0U, FEMU_FS_ASSERTION_MATCH((rp).custom_method, "batchGet"), \
    FEMU_FS_ASSERTION_MATCH((rp).custom_method, "listCollectionIds"), FEMU_FS_ASSERTION_MATCH((rp).custom_method, "runQuery"), \
    FEMU_FS_ASSERTION_MATCH((rp).custom_method, "runAggregationQuery"))

#endif
