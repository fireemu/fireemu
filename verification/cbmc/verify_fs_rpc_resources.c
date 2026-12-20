#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_services.c"

uint8_t nondet_byte(void);

/* Exercise the concrete byte offsets at the end of a database name and at every cut after its documents root. */
void proof_fs_rpc_resources(void) {
  uint8_t name[] = "projects/p/databases/d/documents/a/b";
  name[9] = nondet_byte();
  name[21] = nondet_byte();
  name[33] = nondet_byte();
  name[35] = nondet_byte();
  bool marker = nondet_byte() != 0U;
  if (!marker) name[23] = 'D';
  size_t cut = nondet_byte() % 6U;
  size_t length = cut == 0U ? 22U : 31U + cut;
  femu_slice_t resource = femu_slice_from_bytes(name, length);
  bool project_ok = name[9] != '/', database_ok = name[21] != '/';
  femu_slice_t project = {0}, database = {0}, relative = {0};
  bool found = fs_resource_database(resource, &project, &database);
  assert(found == project_ok);
  if (found) {
    assert(project.ptr == name + 9U && project.len == 1U);
    assert(database.ptr == name + 21U && database.len == (size_t)database_ok);
  }
  project = database = (femu_slice_t){0};
  bool exact = parse_database_resource_name(resource, &project, &database);
  assert(exact == (project_ok && database_ok && length == 22U));
  if (exact) {
    assert(project.ptr == name + 9U && project.len == 1U);
    assert(database.ptr == name + 21U && database.len == 1U);
  } else {
    assert(project.ptr == NULL && database.ptr == NULL);
  }
  project = database = (femu_slice_t){0};
  bool parent = parse_parent_resource_name(resource, &project, &database, &relative);
  bool prefix = project_ok && database_ok && marker && length >= 32U;
  bool pair = length == 36U && name[33] != '/' && name[35] != '/';
  assert(parent == (prefix && (length == 32U || pair)));
  if (prefix) {
    assert(project.ptr == name + 9U && project.len == 1U);
    assert(database.ptr == name + 21U && database.len == 1U);
  } else {
    assert(project.ptr == NULL && database.ptr == NULL);
  }
  if (parent && pair) assert(relative.ptr == name + 33U && relative.len == 3U);
  else assert(relative.len == 0U);
  if (!parent) assert(relative.ptr == NULL);
}
