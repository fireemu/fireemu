#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_services.c"

bool nondet_bool(void);
uint8_t nondet_u8(void);
uint64_t nondet_u64(void);

/* The transport may bind either stream or both, and may also clear its borrowed context. */
void proof_fs_grpc_stream_context(void) {
  femu_grpc_listen_stream_t listen = {0};
  femu_grpc_write_stream_t write = {0};
  femu_grpc_appcheck_context_t original = {0}, replacement = {0};
  femu_grpc_appcheck_context_t *context = nondet_bool() ? &replacement : NULL;
  bool bind_listen = nondet_bool(), bind_write = nondet_bool();
  bool end_user = nondet_bool(), web = nondet_bool(), refused = nondet_bool();
  femu_write_terminal_t terminal = nondet_bool() ? FEMU_WRITE_TERMINAL_EMPTY_OPERATION :
                                  nondet_bool() ? FEMU_WRITE_TERMINAL_FIRST_TOKEN : FEMU_WRITE_TERMINAL_ORDINARY;
  listen.is_end_user = end_user;
  listen.webchannel = web;
  listen.id_refused = refused;
  write.terminal = terminal;
  listen.appcheck = &original;
  write.appcheck = &original;
  femu_services_grpc_stream_bind_appcheck(bind_listen ? &listen : NULL, bind_write ? &write : NULL, context);
  assert(listen.appcheck == (bind_listen ? context : &original));
  assert(write.appcheck == (bind_write ? context : &original));
  assert(femu_services_write_terminal(&write) == terminal);
  assert(femu_services_listen_id_refused(&listen) == refused);
  assert(femu_services_listen_stream_is_end_user(&listen) == (end_user && !web));
  assert(!femu_services_listen_stream_is_end_user(NULL));
}

/* The list must survive either allocation failing and removal of either the head or its successor. */
void proof_fs_grpc_listener_links(void) {
  static femu_services_t svc;
  uint64_t epoch = nondet_u64();
  svc.stream_epoch = epoch;
  femu_grpc_listen_stream_t *first = femu_services_listen_stream_create(&svc);
  femu_grpc_listen_stream_t *second = femu_services_wc_listen_stream_create(&svc);
  assert(svc.listeners == (second ? second : first));
  char owner = (char)nondet_u8(), other = (char)nondet_u8();
  femu_slice_t project = femu_slice_from_bytes((const uint8_t *)&owner, 1U);
  bool bound_first = nondet_bool(), bound_second = nondet_bool();
  if (first) {
    assert(!first->webchannel && first->incarnation == epoch && !first->next);
    assert(first->link == (second ? &second->next : &svc.listeners));
    first->bound_db = bound_first;
    first->project_id = &owner;
    first->project_id_len = 1U;
  }
  if (second) {
    assert(second->webchannel && second->incarnation == epoch);
    assert(second->link == &svc.listeners && second->next == first);
    second->bound_db = bound_second;
    second->project_id = &other;
    second->project_id_len = 1U;
  }
  size_t matched = (first && bound_first ? 1U : 0U) + (second && bound_second && owner == other ? 1U : 0U);
  assert(femu_services_active_listeners(&svc, project) == matched);
  bool remove_head = nondet_bool();
  femu_grpc_listen_stream_t *removed = remove_head ? second : first;
  femu_grpc_listen_stream_t *remaining = remove_head ? first : second;
  if (removed) {
    unlink_listener(removed);
    assert(!removed->link && !removed->next);
    unlink_listener(removed);
  }
  assert(svc.listeners == remaining);
  if (remaining) assert(remaining->link == &svc.listeners && !remaining->next);
  detach_listeners(&svc);
  assert(!svc.listeners && femu_services_active_listeners(&svc, project) == 0U);
  if (first) {
    assert(!first->link && !first->next);
    first->project_id = NULL;
  }
  if (second) {
    assert(!second->link && !second->next);
    second->project_id = NULL;
  }
  femu_services_listen_stream_destroy(first);
  femu_services_listen_stream_destroy(second);
}

/* Even a partially constructed target owns all buffers that were successfully allocated. */
void proof_fs_grpc_stream_release(void) {
  femu_grpc_write_stream_t *write = calloc(1U, sizeof(*write));
  if (write) {
    write->project_id = malloc(1U);
    write->database_id = malloc(1U);
  }
  femu_services_write_stream_destroy(write);
  listen_target_t target = {0};
  target.active = true;
  target.doc_count = 1U;
  target.doc_names = calloc(1U, sizeof(*target.doc_names));
  if (target.doc_names) target.doc_names[0] = malloc(1U);
  target.doc_name_lens = malloc(sizeof(*target.doc_name_lens));
  target.view_count = 1U;
  target.view = calloc(1U, sizeof(*target.view));
  if (target.view) {
    target.view[0].doc_name = malloc(1U);
    target.view[0].raw_val = malloc(1U);
  }
  listen_target_clear(&target);
  assert(!target.active && !target.doc_count && !target.doc_names && !target.doc_name_lens);
  assert(!target.view && !target.view_count);
  listen_target_clear(&target);
}

/* Cover unknown, missing, duplicate, and empty member names without a JSON parser stub. */
void proof_fs_grpc_known_keys(void) {
  const char *known[] = {"a", "b"};
  uint8_t first = nondet_u8(), second = nondet_u8();
  bool first_present = nondet_bool(), second_present = nondet_bool();
  femu_json_member_t members[] = {
    {.key = { .ptr = &first, .len = first_present ? 1U : 0U }},
    {.key = { .ptr = &second, .len = second_present ? 1U : 0U }}
  };
  size_t count = nondet_u8() % 3U;
  size_t allowed = nondet_u8() % 3U;
  femu_json_val_t object = {.kind = FEMU_JSON_OBJECT, .u.object_val = {members, count}};
  bool first_ok = first_present && ((first == 'a' && allowed >= 1U) || (first == 'b' && allowed == 2U));
  bool second_ok = second_present && ((second == 'a' && allowed >= 1U) || (second == 'b' && allowed == 2U));
  bool expected = count == 0U || (first_ok && (count == 1U || second_ok));
  assert(wc_listen_known_keys(&object, known, allowed) == expected);
}
