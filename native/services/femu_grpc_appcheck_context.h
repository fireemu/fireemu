#ifndef FEMU_GRPC_APPCHECK_CONTEXT_H
#define FEMU_GRPC_APPCHECK_CONTEXT_H

#include "femu_slice.h"
#include "femu_auth_token_scan.h"
#include "femu_svc_ascii.h"
#include <string.h>

/* The project of a Firestore resource name (`projects/{p}/databases/...`); empty when it names none. */
static inline femu_slice_t fs_resource_project(femu_slice_t resource) {
  static const char kPrefix[] = "projects/";
  size_t n = sizeof(kPrefix) - 1U;
  // tmt:ignore[comparison-boundary,comparison-margin] 'projects/' alone names no project either way; a shorter resource is only read past its end
  if (resource.len <= n || !femu_svc_prefix(resource.ptr, resource.len, (const uint8_t *)kPrefix, n)) return femu_slice_from_bytes(NULL, 0U);
  size_t end = femu_svc_find(resource.ptr, n, resource.len, '/');
  return femu_slice_from_bytes(resource.ptr + n, end - n);
}

/* Only the data methods that invoke the reference service's caller or stream admission. */
static inline const char *femu_firestore_grpc_appcheck_operation(femu_slice_t path) {
  static const char prefix[] = "/google.firestore.v1.Firestore/";
  static const char *const operations[] = {
      "GetDocument", "ListDocuments", "UpdateDocument", "DeleteDocument", "BatchGetDocuments",
      "BeginTransaction", "Commit", "Rollback", "RunQuery", "ExecutePipeline", "RunAggregationQuery",
      "PartitionQuery", "Write", "Listen", "ListCollectionIds", "BatchWrite", "CreateDocument"};
  size_t start = sizeof(prefix) - 1U;
  if (path.len <= start || !femu_svc_prefix(path.ptr, path.len, (const uint8_t *)prefix, start)) return NULL;
  femu_slice_t method = femu_slice_from_bytes(path.ptr + start, path.len - start);
  for (size_t i = 0U; i < sizeof(operations) / sizeof(operations[0]); i++) {
    if (femu_auth_text_is(method.ptr, method.len, (const uint8_t *)operations[i], strlen(operations[i]))) return operations[i];
  }
  return NULL;
}

#endif
