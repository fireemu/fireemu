/* One translation unit of test/test_ps_fast_paths.c: built twice, with and without FEMU_SCALAR_SCANS, so the libc fast
 * paths of femu_ps_core_rules.h (what production runs) can be compared with the scalar loops (what PAL proves). */
#include "femu_ps_core_rules.h"

#ifdef FEMU_SCALAR_SCANS
#define FAST_PATH_NAME(x) scalar_##x
#else
#define FAST_PATH_NAME(x) fast_##x
#endif

size_t FAST_PATH_NAME(find)(const uint8_t *s, size_t from, size_t n, uint8_t b);
uint32_t FAST_PATH_NAME(shape)(const uint8_t *s, size_t n);
bool FAST_PATH_NAME(split)(const uint8_t *s, size_t n, const uint8_t *c, size_t cn, size_t *project_end);

size_t FAST_PATH_NAME(find)(const uint8_t *s, size_t from, size_t n, uint8_t b) { return femu_ps_core_find(s, from, n, b); }
uint32_t FAST_PATH_NAME(shape)(const uint8_t *s, size_t n) { return femu_ps_project_shape(s, n); }
bool FAST_PATH_NAME(split)(const uint8_t *s, size_t n, const uint8_t *c, size_t cn, size_t *project_end) {
  return femu_ps_name_split_at(s, n, c, cn, project_end);
}
