#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_services.c"

uint8_t nondet_byte(void);

/* The empty-buffer path can fail its one-byte allocation. An existing allocation must be handed off exactly once. */
void proof_fs_rpc_bindings(void) {
  svc_buf_t buffer = {0};
  buffer.oom = nondet_byte() != 0U;
  uint8_t *initial = nondet_byte() ? malloc(1U) : NULL;
  if (initial != NULL) {
    buffer.buf = initial;
    buffer.len = buffer.cap = 1U;
    *initial = 41U;
  }
  uint8_t *heap = NULL;
  size_t size = 3U;
  bool populated = initial != NULL;
  bool ok = sbuf_finish_heap(&buffer, &heap, &size);
  assert(buffer.buf == NULL && buffer.len == 0U && buffer.cap == 0U);
  assert(ok == (heap != NULL));
  assert(size == (ok && populated ? 1U : 0U));
  if (buffer.oom) assert(!ok);
  else if (populated) assert(ok && heap == initial && *heap == 41U);
  free(heap);

  uint16_t status;
  const char *reason, *type;
  femu_slice_t body;
  assert(reply_not_found_text(&status, &reason, &type, &body));
  assert(status == 404U && strcmp(reason, "Not Found") == 0 && strcmp(type, "text/plain; charset=utf-8") == 0);
  assert(body.len == 10U && memcmp(body.ptr, "Not Found\n", 10U) == 0);

  const char *fallback = nondet_byte() ? "fallback" : NULL;
  s_fs_map_detail = nondet_byte() ? "map" : NULL;
  s_fs_decode_detail = nondet_byte() ? "decode" : NULL;
  const char *selected = pb_query_reason(fallback);
  assert(selected == (s_fs_map_detail ? s_fs_map_detail : s_fs_decode_detail ? s_fs_decode_detail : fallback));

  uint8_t project = nondet_byte(), db = nondet_byte();
  bool project_ok = (project >= 'a' && project <= 'z') || (project >= '0' && project <= '9');
  bool db_ok = (db >= 'a' && db <= 'z') || (db >= '0' && db <= '9');
  assert(femu_services_valid_project_database(femu_slice_from_bytes(&project, 1U), femu_slice_from_bytes(&db, 1U)) == (project_ok && db_ok));

  bool listen, write;
  assert(femu_services_grpc_classify_bidi(femu_slice_from_cstr("/google.firestore.v1.Firestore/Listen"), &listen, &write));
  assert(listen && !write);
  assert(femu_services_grpc_classify_bidi(femu_slice_from_cstr("/google.firestore.v1.Firestore/Write"), &listen, &write));
  assert(!listen && write);
  assert(!femu_services_grpc_classify_bidi(femu_slice_from_cstr("/google.firestore.v1.Firestore/Write/"), &listen, &write));
  assert(!listen && !write);
}
