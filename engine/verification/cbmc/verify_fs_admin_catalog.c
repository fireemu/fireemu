#include <assert.h>
#include "femu_firestore_admin.c"

extern uint8_t nondet_byte(void);

/* An empty catalog or a single allocated operation can be reset twice. The retained configuration stays in place. */
void proof_fsadmin_catalog_reset(void) {
  femu_fs_admin_t admin = {0};
  admin.started = true;
  admin.configured_count = 1U;
  admin.cooldown_seconds = 23;
  admin.ops = calloc(1U, sizeof(*admin.ops));
  if (admin.ops != NULL) {
    admin.op_count = admin.op_cap = 1U;
    admin.ops[0].initial = malloc(1U);
  }
  admin.ttl = calloc(1U, sizeof(*admin.ttl));
  if (admin.ttl != NULL) {
    admin.ttl->count = 1U;
    admin.ttl->fields[0].group = malloc(1U);
  }
  femu_fs_admin_reset(&admin, NULL, NULL);
  assert(!admin.started && admin.ops == NULL && admin.op_count == 0U && admin.op_cap == 0U);
  assert(admin.ttl == NULL && admin.configured_count == 1U && admin.cooldown_seconds == 23);
  femu_fs_admin_reset(&admin, NULL, NULL);
  assert(!admin.started && admin.ops == NULL && admin.ttl == NULL && admin.configured_count == 1U);
}

/* Live and deleted lists are independent. The queried identifier is a borrowed byte and need not be NUL-terminated. */
void proof_fsadmin_catalog_lookup(void) {
  femu_fs_admin_t admin = {0};
  fsa_db_t db[2] = {{.project = "p", .database = "x"}, {.project = "p", .database = "y"}};
  admin.dbs = db;
  admin.db_count = 1U;
  admin.deleted = &db[1];
  admin.deleted_count = 1U;
  uint8_t p = nondet_byte(), key = nondet_byte();
  femu_slice_t project = {&p, 1U}, database = {&key, 1U};
  fsa_db_t *live = fsa_live(&admin, project, database);
  assert(live == ((p == 'p' && key == 'x') ? &db[0] : NULL));
  assert(fsa_was_deleted(&admin, project, database) == (p == 'p' && key == 'y'));
}

/* The public wrapper passes the full identifier and the success path returns the original borrowed body. */
void proof_fsadmin_catalog_id_reply(void) {
  uint8_t id[] = {nondet_byte(), 'b', 'c', 'd'};
  femu_slice_t value = {id, sizeof(id)}, body = {0};
  assert(femu_fs_database_id_creatable(value) == (id[0] >= 'a' && id[0] <= 'z'));
  uint16_t status = 0U;
  assert(fsa_ok(&status, &body.ptr, &body.len, value.ptr, value.len));
  assert(status == 200U && body.ptr == id && body.len == sizeof(id));
  assert(fsa_ok(&status, &body.ptr, &body.len, NULL, 0U));
  assert(status == 200U && body.ptr == NULL && body.len == 0U);
  assert(fsa_not_found_text(&status, &body.ptr, &body.len));
  assert(status == 404U && body.len == 10U && body.ptr[9] == '\n');
}
