/* Exercise the production codec directly. No filesystem or daemon is involved. */
#include "femu_fs_managed_export_codec.h"
#include "femu_services.h"
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
  static uint8_t buf[100000];
  size_t len = fread(buf, 1, sizeof(buf), stdin);
  if (len == sizeof(buf) || ferror(stdin) || argc < 2) return 2;
  femu_slice_t input = femu_slice_from_bytes(buf, len);
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 4096, 4 * 1024 * 1024)) return 2;
  size_t count = 0;
  uint64_t bytes = 0;
  const char *error = NULL;
  bool ok = false;
  if (argc == 4 && !strcmp(argv[1], "encode")) {
    femu_slice_t db = femu_slice_from_cstr(argv[2]);
    femu_value_t value = {.kind = FEMU_VAL_STRING, .u.slice_val = input};
    femu_map_entry_t entry = {femu_slice_from_cstr("text"), &value};
    femu_fs_managed_doc_t docs[] = {
      {femu_slice_from_cstr("demo"), db, femu_slice_from_cstr(argv[3]),
       {.kind = FEMU_VAL_MAP, .u.map_val = {&entry, 1}}},
      {femu_slice_from_cstr("demo"), db, femu_slice_from_cstr("c/end"), {.kind = FEMU_VAL_MAP}}
    };
    femu_fs_managed_file_t *files;
    uint64_t n;
    ok = femu_fs_managed_encode_export(femu_slice_from_cstr("run"), db, NULL, 0, NULL, 0,
                                      1, 2, docs, 2, false, &arena, &files, &count, &n, &bytes)
         && count == 3 && n == 2;
    for (size_t i = 0; ok && i < count; i++) {
      femu_slice_t data = files[i].bytes;
      ok = printf("%zu\n", data.len) > 0 && fwrite(data.ptr, 1, data.len, stdout) == data.len;
    }
  } else if (!strcmp(argv[1], "overall")) {
    femu_fs_overall_entry_t *entries;
    ok = femu_fs_managed_read_overall(input, &arena, &entries, &count, &error) == FEMU_FS_IMP_OK &&
         count == 1 && femu_slice_eq(entries[0].metadata_file, femu_slice_from_cstr(
           "all_namespaces/all_kinds/all_namespaces_all_kinds.export_metadata"));
    if (ok) printf("%llu\n", (unsigned long long)entries[0].documents);
  } else if (!strcmp(argv[1], "partition")) {
    femu_slice_t *names;
    ok = femu_fs_managed_read_partition_outputs(input, &arena, &names, &count, &error) == FEMU_FS_IMP_OK &&
         count == 1 && femu_slice_eq(names[0], femu_slice_from_cstr("output-0"));
  } else if (!strcmp(argv[1], "output")) {
    femu_fs_managed_doc_t *docs;
    ok = femu_fs_managed_read_output(input, 100, &arena, &docs, &count, &bytes, &error) == FEMU_FS_IMP_OK;
    if (ok) printf("%zu %llu\n", count, (unsigned long long)bytes);
    for (size_t i = 0; ok && i < count; i++) {
      const femu_value_t values[] = {
        {.kind = FEMU_VAL_STRING, .u.slice_val = docs[i].project},
        {.kind = FEMU_VAL_STRING, .u.slice_val = docs[i].database},
        {.kind = FEMU_VAL_STRING, .u.slice_val = docs[i].rel_path},
        docs[i].fields_map
      };
      for (size_t j = 0; ok && j < sizeof(values) / sizeof(values[0]); j++) {
        femu_slice_t json;
        ok = femu_fs_value_to_json(&values[j], &arena, &json) &&
             fwrite(json.ptr, 1, json.len, stdout) == json.len && putchar('\n') != EOF;
      }
    }
  }
  femu_arena_destroy(&arena);
  return ok && !ferror(stdout) ? 0 : 1;
}
