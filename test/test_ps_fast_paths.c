/* The libc fast paths of femu_ps_core_rules.h (femu_ps_core_find, femu_ps_project_shape, femu_ps_name_split_at) must
 * answer exactly as the scalar loops PAL proves: random resource names, boundary lengths and random bytes. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

size_t fast_find(const uint8_t *s, size_t from, size_t n, uint8_t b);
size_t scalar_find(const uint8_t *s, size_t from, size_t n, uint8_t b);
uint32_t fast_shape(const uint8_t *s, size_t n);
uint32_t scalar_shape(const uint8_t *s, size_t n);
bool fast_split(const uint8_t *s, size_t n, const uint8_t *c, size_t cn, size_t *project_end);
bool scalar_split(const uint8_t *s, size_t n, const uint8_t *c, size_t cn, size_t *project_end);

static uint64_t state = 0x9E3779B97F4A7C15ULL;
static uint64_t next_random(void) {
  state ^= state << 13;
  state ^= state >> 7;
  state ^= state << 17;
  return state;
}

int main(int argc, char **argv) {
  long iterations = argc > 1 ? atol(argv[1]) : 200000L;
  static const char *const collections[] = {"topics", "subscriptions", "snapshots", "", "t"};
  static const char *const pieces[] = {"projects/", "p", "proj-1", "/", "topics", "subscriptions",
                                       "snapshots", "x", "//", "t", "projects", "a/b"};
  uint8_t name[300];
  uint64_t checks = 0U, mismatches = 0U, accepted = 0U;
  for (long it = 0; it < iterations; it++) {
    size_t n = 0U;
    int parts = (int)(next_random() % 7U);
    for (int k = 0; k < parts; k++) {
      const char *piece = pieces[next_random() % 12U];
      size_t len = strlen(piece);
      if (n + len < sizeof name) {
        memcpy(name + n, piece, len);
        n += len;
      }
    }
    if (next_random() % 2U == 0U) {
      /* A well-formed name `projects/{p}/{collection}/{id}`, then maybe one byte changed below. */
      const char *coll = collections[next_random() % 5U];
      n = (size_t)snprintf((char *)name, sizeof name, "projects/%.*s/%s/%.*s", (int)(next_random() % 4U), "abcd", coll,
                           (int)(next_random() % 4U), "wxyz");
    }
    if (next_random() % 5U == 0U) {
      size_t extra = next_random() % 270U;
      while (extra-- > 0U && n < sizeof name) name[n++] = (uint8_t)(next_random() % 4U == 0U ? '/' : 'a' + next_random() % 3U);
    }
    if (n > 0U && next_random() % 7U == 0U) name[next_random() % n] = (uint8_t)next_random();
    size_t from = n > 0U ? next_random() % (n + 1U) : 0U;
    uint8_t byte = next_random() % 2U ? '/' : (uint8_t)next_random();
    checks += 3U;
    if (fast_find(name, from, n, byte) != scalar_find(name, from, n, byte)) mismatches++;
    if (fast_shape(name, n) != scalar_shape(name, n)) mismatches++;
    const char *collection = collections[next_random() % 5U];
    size_t fast_end = 7U, scalar_end = 7U;
    bool fast = fast_split(name, n, (const uint8_t *)collection, strlen(collection), &fast_end);
    bool scalar = scalar_split(name, n, (const uint8_t *)collection, strlen(collection), &scalar_end);
    if (fast != scalar || (fast && fast_end != scalar_end)) mismatches++;
    accepted += fast;
  }
  printf("ps fast paths: %llu checks, %llu names accepted, %llu mismatches\n", (unsigned long long)checks,
         (unsigned long long)accepted, (unsigned long long)mismatches);
  return mismatches == 0U && accepted > 0U ? 0 : 1;
}
