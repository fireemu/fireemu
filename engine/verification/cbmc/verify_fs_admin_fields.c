#include <assert.h>
#include "femu_firestore_admin.c"

extern uint8_t nondet_byte(void);

/* The list comparator receives pointers to NUL-terminated names. Order equal prefixes by the next unsigned byte. */
void proof_fsadmin_fields_order(void) {
  uint8_t x = nondet_byte(), y = nondet_byte();
  const char left[] = {'a', (char)x, 0}, right[] = {'a', (char)y, 0};
  uint8_t g = nondet_byte(), h = nondet_byte();
  const char first[] = {'g', (char)g, 0}, second[] = {'g', (char)h, 0};
  fsa_field_name_t a = {first, left}, b = {second, right};
  int order = fsa_name_cmp(&a, &b);
  assert((order < 0) == (g == h ? x < y : g < h));
  assert((order > 0) == (g == h ? x > y : g > h));
  assert((order == 0) == (g == h ? x == y : g == h));
}

/* A mode differs if either its scope or its vector dimension differs. Reaching six modes still permits duplicates. */
void proof_fsadmin_fields_modes(void) {
  femu_fs_sf_mode_t modes[2] = {{false, FEMU_FS_INDEX_VECTOR, 7U}, {true, FEMU_FS_INDEX_VECTOR, 9U}};
  bool group = nondet_byte() != 0U;
  uint32_t dim = nondet_byte();
  femu_fs_sf_mode_t mode = {group, FEMU_FS_INDEX_VECTOR, dim};
  bool present = fsa_has_mode(modes, 2U, mode);
  assert(present == (group ? dim == 9U : dim == 7U));
  size_t count = 6U, slot;
  assert(femu_fs_mode_insert(present, &count, &slot) == (present ? 1U : 0U));
  assert(count == 6U && slot == 6U);
  assert(femu_fs_config_vector(false, false, true, dim, true) == (dim ? 3U : 1U));
}

/* At the last catalog position check both shift boundaries. A disabled absent field cannot evict another policy. */
void proof_fsadmin_fields_ttl(void) {
  bool exists = nondet_byte() != 0U, same = nondet_byte() != 0U, enable = nondet_byte() != 0U;
  size_t at = nondet_byte() % 64U, move;
  uint32_t edit = femu_fs_ttl_edit(64U, at, exists, same, enable, false, &move);
  if (exists && same) {
    assert(edit == (enable ? 3U : 2U));
    assert(move == (enable ? 0U : 63U - at));
  } else {
    assert(edit == (enable ? 0U : 1U) && move == 0U);
  }
  assert(femu_fs_ttl_edit(63U, at, false, false, true, false, &move) == 4U);
  assert(move == 63U - at);
  assert(femu_fs_ttl_edit(64U, 64U, false, false, true, false, &move) == 0U);
  size_t next;
  assert(femu_fs_sweep_result(false, 1023U, 1U, &next) == 2U && next == 1024U);
  assert(femu_fs_sweep_result(false, 1023U, 2U, &next) == 0U && next == 1023U);
}

/* Reading the service's TTL list borrows its head, with an absent Admin service and an empty list both returning null. */
void proof_fsadmin_fields_catalog(void) {
  femu_services_t svc;
  femu_fs_admin_t admin;
  femu_fs_ttl_catalog_t head;
  svc.fs_admin = NULL;
  assert(femu_fs_admin_ttl_catalogs(&svc) == NULL);
  svc.fs_admin = &admin;
  admin.ttl = NULL;
  assert(femu_fs_admin_ttl_catalogs(&svc) == NULL);
  admin.ttl = &head;
  assert(femu_fs_admin_ttl_catalogs(&svc) == &head && svc.fs_admin == &admin && admin.ttl == &head);
}
