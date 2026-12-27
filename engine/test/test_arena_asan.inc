/* The arena under AddressSanitizer (native/base/femu_arena.{h,c}, FEMU_ARENA_ASAN).

   An arena hands out slices of one large chunk, so reading or writing one byte past an allocation stays inside the
   chunk and ASan does not see it. In ASan builds every allocation is backed by its own heap block, so ASan's redzones
   sit right after (and before) it, and a rewind (restore / reset_state) frees the blocks it discards. These tests
   check, in a child process of this binary, that ASan stops such accesses, and that the last byte of an allocation and
   blocks kept across a rewind stay usable. In other builds FEMU_ARENA_ASAN is 0 and only the in-bounds cases run.

   test/test_main.c lists each suite in FEMU_TEST_SUITES_ARENA_ASAN and test/suites/11-arena-asan.suite. */

#if FEMU_ARENA_ASAN
#include <sanitizer/asan_interface.h>
#endif
#include "femu_ps_rest_json.h"
#include "femu_rtdb_json.h"
#include <spawn.h>
#include <sys/wait.h>
#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif

#define FEMU_TEST_SUITES_ARENA_ASAN(X) \
  X(test_arena_realloc)                \
  X(test_arena_json_growth)            \
  X(test_arena_sbuf)                   \
  X(test_arena_asan_mode)              \
  X(test_arena_asan_pict)              \
  X(test_arena_asan_rewinds)           \
  X(test_arena_asan_many_blocks)       \
  X(test_arena_asan_grpc_error_text)   \
  X(test_arena_asan_child)

typedef enum { AA_LAST_READ, AA_LAST_WRITE, AA_PAST_READ, AA_PAST_WRITE, AA_BEFORE_READ } aa_access_t;
typedef enum { AA_FRESH, AA_RESTORE_SAME, AA_RESET, AA_RESTORE_EARLIER } aa_life_t;

typedef struct {
  size_t align;
  size_t size;
  aa_access_t access;
  aa_life_t life;
} aa_case_t;

static FILE *aa_open_cases(void) {
  FILE *cases = fopen("verification/pict/arena-asan.tsv", "r");
  CHECK(cases != NULL);
  char header[64];
  CHECK(fgets(header, sizeof(header), cases) != NULL);
  CHECK(strcmp(header, "Align\tSize\tAccess\tLife\n") == 0);
  return cases;
}

static size_t aa_case_option(const char *value, const char *const *options, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (strcmp(value, options[i]) == 0) {
      return i;
    }
  }
  CHECK(false);
  return 0U;
}

static bool aa_read_case(FILE *cases, aa_case_t *c) {
  static const char *const accesses[] = {"last_read", "last_write", "past_read", "past_write", "before_read"};
  static const char *const lifetimes[] = {"fresh", "restore_same", "reset", "restore_earlier"};
  char line[128];
  if (fgets(line, sizeof(line), cases) == NULL) {
    CHECK(feof(cases));
    return false;
  }
  char access[32], life[32];
  CHECK(sscanf(line, "%zu\t%zu\t%31s\t%31s", &c->align, &c->size, access, life) == 4);
  c->access = (aa_access_t)aa_case_option(access, accesses, sizeof(accesses) / sizeof(accesses[0]));
  c->life = (aa_life_t)aa_case_option(life, lifetimes, sizeof(lifetimes) / sizeof(lifetimes[0]));
  return true;
}

/* Gets an allocation of `c->size` bytes aligned to `c->align` and puts it in the state `c->life` names. */
static uint8_t *aa_prepare(femu_arena_t *arena, const aa_case_t *c) {
  CHECK(femu_arena_init(arena, 64U));
  /* A first allocation, so the one under test does not start the chunk. */
  CHECK(femu_arena_alloc_aligned(arena, 3U, 1U) != NULL);
  CHECK(femu_arena_rebaseline(arena));
  CHECK(femu_arena_checkpoint(arena, 1U));
  uint8_t *p = (uint8_t *)femu_arena_alloc_aligned(arena, c->size, c->align);
  CHECK(p != NULL);
  CHECK((((uintptr_t)p) & (c->align - 1U)) == 0U);
  if (c->size > 0U) {
    memset(p, 0x5A, c->size);
  }
  switch (c->life) {
    case AA_FRESH:
      break;
    case AA_RESTORE_SAME:
      CHECK(femu_arena_checkpoint(arena, 2U));
      CHECK(femu_arena_alloc_aligned(arena, 40U, 8U) != NULL);
      CHECK(femu_arena_restore(arena, 2U));
      break;
    case AA_RESET:
      femu_arena_reset_state(arena);
      break;
    case AA_RESTORE_EARLIER:
      CHECK(femu_arena_restore(arena, 1U));
      break;
  }
  return p;
}

static void aa_touch(uint8_t *p, const aa_case_t *c) {
  volatile uint8_t *v = p;
  switch (c->access) {
    case AA_LAST_READ:
      CHECK(v[c->size - 1U] == 0x5AU);
      break;
    case AA_LAST_WRITE:
      v[c->size - 1U] = 0x11U;
      CHECK(v[c->size - 1U] == 0x11U);
      break;
    case AA_PAST_READ:
      (void)v[c->size];
      break;
    case AA_PAST_WRITE:
      v[c->size] = 0x11U;
      break;
    case AA_BEFORE_READ:
      (void)v[-1];
      break;
  }
}

/* Whether ASan must stop the access: anything outside the allocation, and any access once a rewind discarded it. */
static bool aa_expect_detected(const aa_case_t *c) {
  return c->access == AA_PAST_READ || c->access == AA_PAST_WRITE || c->access == AA_BEFORE_READ ||
         c->life == AA_RESET || c->life == AA_RESTORE_EARLIER;
}

/* The child side of test_arena_asan_pict: with FEMU_ARENA_ASAN_CASE=<row> in the environment it runs that row's access
   and returns (exit 0) unless ASan stops it; in a normal run the variable is unset and it does nothing. */
static FEMU_TEST_NOINLINE void test_arena_asan_child(void) {
  const char *row = getenv("FEMU_ARENA_ASAN_CASE");
  if (row == NULL) {
    return;
  }
  size_t target = (size_t)strtoul(row, NULL, 10);
  FILE *cases = aa_open_cases();
  aa_case_t c;
  for (size_t i = 0U; i <= target; i++) {
    CHECK(aa_read_case(cases, &c));
  }
  CHECK(fclose(cases) == 0);
  femu_arena_t arena;
  uint8_t *p = aa_prepare(&arena, &c);
  aa_touch(p, &c);
  femu_arena_destroy(&arena);
}

#if FEMU_ARENA_ASAN
#define AA_ASAN_EXIT 86

/* The path of this test binary, to run it again as the child. */
static bool aa_self_path(char *out, size_t cap) {
#if defined(__APPLE__)
  uint32_t size = (uint32_t)cap;
  return _NSGetExecutablePath(out, &size) == 0;
#else
  ssize_t n = readlink("/proc/self/exe", out, cap - 1U);
  if (n <= 0) {
    return false;
  }
  out[n] = '\0';
  return true;
#endif
}

/* Runs row `i` in a fresh process of this binary (a fork copies ASan's whole state, and an abort on macOS goes through
   the crash reporter: seconds per row). ASan's report is not symbolized and ends the child with AA_ASAN_EXIT; any
   other way out fails the test. Returns whether ASan stopped the child. */
static bool aa_child_stopped(const char *self, const char *suite_file, size_t i) {
  char asan[] = "ASAN_OPTIONS=detect_leaks=0:abort_on_error=0:symbolize=0:print_summary=0:exitcode=86";
  char ubsan[] = "UBSAN_OPTIONS=print_stacktrace=0";
  char suite[PATH_MAX + 32];
  char row[64];
  snprintf(suite, sizeof(suite), "FEMU_TEST_SUITE_FILE=%s", suite_file);
  snprintf(row, sizeof(row), "FEMU_ARENA_ASAN_CASE=%zu", i);
  char *envp[] = {asan, ubsan, suite, row, NULL};
  char *argv[] = {(char *)self, NULL};
  posix_spawn_file_actions_t fa;
  CHECK(posix_spawn_file_actions_init(&fa) == 0);
  CHECK(posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, "/dev/null", O_WRONLY, 0) == 0);
  CHECK(posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0) == 0);
  pid_t pid = -1;
  CHECK(posix_spawn(&pid, self, &fa, NULL, argv, envp) == 0);
  posix_spawn_file_actions_destroy(&fa);
  int status = 0;
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status));
  CHECK(WEXITSTATUS(status) == 0 || WEXITSTATUS(status) == AA_ASAN_EXIT);
  return WEXITSTATUS(status) == AA_ASAN_EXIT;
}
#endif

static FEMU_TEST_NOINLINE void test_arena_asan_mode(void) {
  /* The ASan path must not switch itself off: the test binary built with -fsanitize=address has it on, unless the
     build asks for the plain arena (-DFEMU_ARENA_NO_ASAN_BLOCKS, used to measure what the blocks add). */
#if defined(FEMU_ARENA_NO_ASAN_BLOCKS)
  CHECK(FEMU_ARENA_ASAN == 0);
#elif defined(__SANITIZE_ADDRESS__)
  CHECK(FEMU_ARENA_ASAN == 1);
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
  CHECK(FEMU_ARENA_ASAN == 1);
#else
  CHECK(FEMU_ARENA_ASAN == 0);
#endif
#else
  CHECK(FEMU_ARENA_ASAN == 0);
#endif
}

/* Each PICT row: in the ASan build a child process stops with ASan's exit code exactly when the access is outside the
   allocation or after a rewind discarded it; the last byte of a live allocation stays usable. */
static FEMU_TEST_NOINLINE void test_arena_asan_pict(void) {
#if FEMU_ARENA_ASAN
  char self[PATH_MAX];
  CHECK(aa_self_path(self, sizeof(self)));
  const char *tmp = getenv("TMPDIR");
  char suite_file[PATH_MAX];
  snprintf(suite_file, sizeof(suite_file), "%s/femu-arena-asan.XXXXXX", tmp != NULL && tmp[0] != '\0' ? tmp : "/tmp");
  int fd = mkstemp(suite_file);
  CHECK(fd >= 0);
  static const char kChildSuite[] = "test_arena_asan_child\n";
  CHECK(write(fd, kChildSuite, sizeof(kChildSuite) - 1U) == (ssize_t)(sizeof(kChildSuite) - 1U));
  close(fd);
#endif
  size_t detected = 0U, clean = 0U;
  FILE *cases = aa_open_cases();
  aa_case_t current;
  while (aa_read_case(cases, &current)) {
    const aa_case_t *c = &current;
    bool expect = aa_expect_detected(c);
#if FEMU_ARENA_ASAN
    {
      /* The setup alone succeeds in-process, so a stopped child means the access itself was caught. */
      femu_arena_t arena;
      (void)aa_prepare(&arena, c);
      femu_arena_destroy(&arena);
    }
    size_t i = detected + clean;
    bool stopped = aa_child_stopped(self, suite_file, i);
    if (stopped != expect) {
      fprintf(stderr, "arena-asan case %zu (align %zu size %zu access %d life %d): stopped %d, expected %d\n", i,
              c->align, c->size, (int)c->access, (int)c->life, (int)stopped, (int)expect);
    }
    CHECK(stopped == expect);
#else
    /* Without ASan only the in-bounds cases are defined behaviour; run them in-process. */
    if (!expect) {
      femu_arena_t arena;
      uint8_t *p = aa_prepare(&arena, c);
      aa_touch(p, c);
      femu_arena_destroy(&arena);
    }
#endif
    if (expect) {
      detected++;
    } else {
      clean++;
    }
  }
#if FEMU_ARENA_ASAN
  (void)unlink(suite_file);
#endif
  CHECK(fclose(cases) == 0);
  CHECK(detected > 0U && clean > 0U);
}

/* Blocks kept across rewinds stay usable, and the ones a rewind discards are freed exactly once (in the ASan build a
   double free or a leak of a kept block would abort here or under test-leaks). */
static FEMU_TEST_NOINLINE void test_arena_asan_rewinds(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 32U));
  uint8_t *base = (uint8_t *)femu_arena_alloc_aligned(&arena, 5U, 1U);
  CHECK(base != NULL);
  memcpy(base, "base", 5U);
  CHECK(femu_arena_rebaseline(&arena));
  for (int round = 0; round < 3; round++) {
    CHECK(femu_arena_checkpoint(&arena, 1U));
    uint8_t *a = (uint8_t *)femu_arena_calloc(&arena, 3U, 7U);
    CHECK(a != NULL && a[20] == 0U);
    a[20] = 9U;
    CHECK(femu_arena_checkpoint(&arena, 2U));
    uint8_t *b = (uint8_t *)femu_arena_alloc(&arena, 100U);
    CHECK(b != NULL);
    memset(b, 1, 100U);
    /* Restore to the end of `a`: `a` stays, `b` goes. */
    CHECK(femu_arena_restore(&arena, 2U));
    CHECK(a[20] == 9U);
    /* An idempotent restore frees nothing. */
    CHECK(femu_arena_restore(&arena, 2U));
    CHECK(a[20] == 9U);
    uint8_t *c = (uint8_t *)femu_arena_alloc(&arena, 4000U);
    CHECK(c != NULL);
    c[3999] = 7U;
    femu_arena_reset_state(&arena);
    CHECK(memcmp(base, "base", 5U) == 0);
  }
  /* reset_state at the baseline twice in a row frees nothing the second time. */
  femu_arena_reset_state(&arena);
  CHECK(memcmp(base, "base", 5U) == 0);
  /* A size-0 allocation is distinct and has no usable byte. */
  uint8_t *z0 = (uint8_t *)femu_arena_alloc(&arena, 0U);
  uint8_t *z1 = (uint8_t *)femu_arena_alloc(&arena, 0U);
  CHECK(z0 != NULL && z1 != NULL && z0 != z1);
  femu_arena_destroy(&arena);
  CHECK(arena.head == NULL);
  /* Destroying a zeroed arena and allocating from it stay harmless. */
  femu_arena_destroy(&arena);
  CHECK(femu_arena_alloc(&arena, 1U) == NULL);
}

/* Reads the `grpc-message` value of the first HEADERS frame on stream 1 in `rx` (HPACK literal, new name). */
static bool aa_grpc_message(const uint8_t *rx, size_t rx_len, char *out, size_t cap) {
  static const char kName[] = "grpc-message";
  for (size_t at = 0U; at + 13U < rx_len; at++) {
    if (rx[at] != 12U || memcmp(rx + at + 1U, kName, 12U) != 0) continue;
    size_t p = at + 13U;
    size_t len = rx[p] & 0x7FU;
    p++;
    if (len == 127U) {
      size_t shift = 0U;
      while (p < rx_len) {
        uint8_t b = rx[p++];
        len += (size_t)(b & 0x7FU) << shift;
        shift += 7U;
        if ((b & 0x80U) == 0U) break;
      }
    }
    if (p + len > rx_len || len + 1U > cap) return false;
    memcpy(out, rx + p, len);
    out[len] = '\0';
    return true;
  }
  return false;
}

/* The trailers-only gRPC error (native/io/femu_server.c send_trailers_only_and_close_stream) carries the service's
   text, which a service may build in the scratch arena (`Document "<name>" not found.`). Resetting the scratch arena
   before encoding it discarded that text: the percent-encoding then wrote over the bytes it was still reading, and
   the ASan arena reports the read as use after free. A long non-ASCII document id makes the encoding grow past the
   gap between the two, so the text comes out wrong without ASan too. */
static FEMU_TEST_NOINLINE void test_arena_asan_grpc_error_text(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "arena-asan";
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  static const char kPrefix[] = "projects/arena-asan/databases/(default)/documents/c/";
  static char name[sizeof(kPrefix) + 1400U];
  static char want[64U + sizeof(name) * 3U];
  memcpy(name, kPrefix, sizeof(kPrefix) - 1U);
  size_t name_len = sizeof(kPrefix) - 1U;
  for (size_t i = 0U; i < 700U; i++) {
    name[name_len++] = (char)0xC3; /* U+00E9 */
    name[name_len++] = (char)0xA9;
  }
  name[name_len] = '\0';
  /* gRPC percent-encodes the bytes outside 0x20..0x7E (and '%'). */
  size_t w = (size_t)snprintf(want, sizeof(want), "Document \"%s", kPrefix);
  for (size_t i = 0U; i < 700U; i++) {
    memcpy(want + w, "%C3%A9", 6U);
    w += 6U;
  }
  memcpy(want + w, "\" not found.", 13U);

  static uint8_t block[512];
  size_t hb = 0U;
  block[hb++] = 0x83U; /* :method POST */
  block[hb++] = 0x86U; /* :scheme http */
  hb += ace_hpack_literal(block + hb, ":path", "/google.firestore.v1.Firestore/GetDocument");
  hb += ace_hpack_literal(block + hb, "content-type", "application/grpc");
  hb += ace_hpack_literal(block + hb, "authorization", "Bearer owner");
  static uint8_t frame[512 + 9];
  femu_h2_write_frame_header(frame, (uint32_t)hb, FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, 1U);
  memcpy(frame + 9U, block, hb);
  int fd = m5_h2_open(&srv, srv.bound_firestore_port);
  m5_h2_write_all(fd, &srv, frame, 9U + hb);
  static uint8_t pb[2048];
  size_t n = 0U;
  pb[n++] = 0x0AU;
  pb[n++] = (uint8_t)((name_len & 0x7FU) | 0x80U);
  pb[n++] = (uint8_t)(name_len >> 7U);
  memcpy(pb + n, name, name_len);
  n += name_len;
  m5_h2_send_grpc_msg(fd, &srv, 1U, pb, n, true);
  /* Keep the raw bytes (m5_h2_pump_collect consumes them): pump until the trailers' status arrives. */
  static uint8_t rx[65536];
  size_t rx_len = 0U;
  for (int spin = 0; spin < 200 && memmem(rx, rx_len, "\x0bgrpc-status", 12U) == NULL; spin++) {
    (void)femu_server_step(&srv, 1);
    ssize_t r = read(fd, rx + rx_len, sizeof(rx) - rx_len);
    if (r > 0) rx_len += (size_t)r;
  }
  close(fd);
  CHECK(memmem(rx, rx_len, "\x0bgrpc-status\x01" "5", 14U) != NULL);
  static char msg[sizeof(want)];
  CHECK(aa_grpc_message(rx, rx_len, msg, sizeof(msg)));
  if (strcmp(msg, want) != 0) fprintf(stderr, "grpc-message: %.160s\n want: %.160s\n", msg, want);
  CHECK(strcmp(msg, want) == 0);
  femu_server_destroy(&srv);
}

/* Enough allocations to grow the block list several times, then rewinds through the middle and the start. */
static FEMU_TEST_NOINLINE void test_arena_asan_many_blocks(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  CHECK(femu_arena_checkpoint(&arena, 1U));
  uint8_t *kept[600];
  for (size_t i = 0U; i < 600U; i++) {
    kept[i] = (uint8_t *)femu_arena_alloc_aligned(&arena, 1U + (i % 17U), (size_t)1U << (i % 5U));
    CHECK(kept[i] != NULL);
    kept[i][i % 17U] = (uint8_t)i;
    if (i == 299U) {
      CHECK(femu_arena_checkpoint(&arena, 2U));
    }
  }
  CHECK(femu_arena_restore(&arena, 2U));
  for (size_t i = 0U; i < 300U; i++) {
    CHECK(kept[i][i % 17U] == (uint8_t)i);
  }
  for (size_t i = 0U; i < 1000U; i++) {
    CHECK(femu_arena_alloc(&arena, 24U) != NULL);
  }
  CHECK(femu_arena_restore(&arena, 1U));
  CHECK(arena.total_used == 0U);
  CHECK(femu_arena_alloc(&arena, 8U) != NULL);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_arena_realloc(void) {
  FILE *cases = fopen("verification/pict/arena-realloc.tsv", "r");
  char line[128];
  CHECK(cases && fgets(line, sizeof(line), cases));
  size_t rows = 0U;
  femu_arena_t a;
  while (fgets(line, sizeof(line), cases)) {
    size_t tail, chunk, budget, align, cap;
    CHECK(sscanf(line, "%zu%zu%zu%zu%zu", &tail, &chunk, &budget, &align, &cap) == 5);
    CHECK(femu_arena_init_bounded(&a, chunk, budget));
    uint8_t *old = femu_arena_realloc(&a, NULL, 0U, 8U, align);
    CHECK(old != NULL);
    memcpy(old, "abcdefgh", 8U);
    uint8_t *guard = tail ? NULL : femu_arena_alloc(&a, 8U);
    if (!tail) {
      CHECK(guard != NULL);
      memset(guard, 42, 8U);
    }
    size_t before = a.total_used;
    bool extend = !FEMU_ARENA_ASAN && tail && cap >= 8U && cap <= chunk;
    size_t expected = extend ? cap : before + cap;
    uint8_t *next = femu_arena_realloc(&a, old, 8U, cap, align);
    CHECK(memcmp(old, "abcdefgh", 8U) == 0);
    CHECK(a.allocation_failed == (expected > budget));
    if (expected > budget) {
      CHECK(next == NULL && a.total_used == before && a.curr->used == before);
    } else {
      CHECK(next && (next == old) == extend && (uintptr_t)next % align == 0U);
      CHECK(a.total_used == expected && a.curr->base_total + a.curr->used == expected);
      CHECK(memcmp(next, "abcdefgh", cap < 8U ? cap : 8U) == 0);
      next[cap - 1U] = 99U;
      if (guard) CHECK(guard[0] == 42 && guard[7] == 42);
#if FEMU_ARENA_ASAN
      CHECK(__asan_address_is_poisoned(old + 8U));
      CHECK(!__asan_address_is_poisoned(next + cap - 1U));
      CHECK(__asan_address_is_poisoned(next + cap));
#endif
    }
    femu_arena_destroy(&a);
    rows++;
  }
  CHECK(feof(cases) && rows >= 4U);
  fclose(cases);

  CHECK(femu_arena_init(&a, 8U));
  CHECK(femu_arena_alloc(&a, 8U));
  uint8_t *p = femu_arena_alloc(&a, 8U);
  CHECK(p && a.curr->base_total == 8U);
  p[0] = 17U;
  a.max_total_bytes = 23U;
  CHECK(!femu_arena_realloc(&a, p, 8U, 16U, 8U));
  CHECK(a.allocation_failed && a.total_used == 16U && a.curr->used == 8U && p[0] == 17U);
  CHECK(!femu_arena_realloc(&a, p, 8U, SIZE_MAX, 8U));
  CHECK(!femu_arena_realloc(&a, p, 8U, 9U, 3U));
  femu_arena_destroy(&a);

  CHECK(femu_arena_init(&a, 64U));
  CHECK(femu_arena_alloc_aligned(&a, 1U, 1U));
  p = femu_arena_alloc_aligned(&a, 3U, 1U);
  CHECK(p);
  memcpy(p, "abc", 3U);
  uint8_t *aligned = femu_arena_realloc(&a, p, 3U, 5U, 16U);
  CHECK(aligned && (uintptr_t)aligned % 16U == 0U && memcmp(aligned, "abc", 3U) == 0);
  femu_arena_destroy(&a);
}

static FEMU_TEST_NOINLINE void test_arena_sbuf(void) {
  femu_arena_t a;
  CHECK(femu_arena_init(&a, 256U));
  femu_sbuf_t b;
  femu_slice_t out;
  femu_sbuf_init(&b, &a, 4U);
  CHECK(femu_sbuf_puts(&b, "abc"));
  uint8_t *p = b.buf;
  CHECK(femu_sbuf_finish_arena(&b, &out));
  CHECK(out.ptr == p && out.len == 3U && out.ptr[3] == 0U && !b.buf);
  femu_sbuf_init(&b, &a, 2U);
  CHECK(femu_sbuf_puts(&b, "abcd") && b.cap == 4U);
  CHECK(femu_sbuf_finish_arena(&b, &out));
  CHECK(out.len == 4U && memcmp(out.ptr, "abcd", 5U) == 0);
  femu_sbuf_init(&b, &a, 0U);
  CHECK(femu_sbuf_finish_arena(&b, &out));
  CHECK(out.ptr && out.len == 0U && !out.ptr[0]);
  femu_arena_destroy(&a);
  femu_sbuf_init(&b, NULL, 1U);
  CHECK(femu_sbuf_puts(&b, "heap") && !memcmp(b.buf, "heap", 4U));
  femu_sbuf_free(&b);
}

/* Grow both RTDB parser arrays past 16 and 32, and cross the Pub/Sub stack sort limit. */
static FEMU_TEST_NOINLINE void test_arena_json_growth(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 16384U));
  femu_ps_jv_t *obj = femu_ps_jv_obj(&arena);
  char keys[33][4];
  femu_ps_buf_t text;
  for (size_t n = 0; n < 33U; n++) {
    CHECK(snprintf(keys[n], sizeof(keys[n]), "%02zu", 32U - n) == 2);
    CHECK(femu_ps_jv_put(obj, keys[n], femu_ps_jv_int(&arena, 1)));
    if (n < 31U) continue;
    femu_ps_buf_init(&text);
    size_t before = arena.total_used;
    CHECK(femu_ps_jv_write(obj, false, FEMU_PS_SCHEMA_MAP, &text));
    if (n == 31U) {
      CHECK(arena.total_used == before);
      femu_ps_buf_free(&text);
    } else {
      CHECK(arena.total_used == before);
    }
  }
  femu_rtdb_json_read_opts_t opts = {.record_keys = true};
  femu_rtdb_json_read_t read;
  CHECK(femu_rtdb_json_read((const uint8_t *)text.ptr, text.len, &opts, &arena, &read) == FEMU_RTDB_JSON_READ_OK);
  CHECK(read.key_count == 33U && read.json->count == 33U);
  for (size_t i = 0; i < read.key_count; i++) {
    CHECK(read.keys[i].key_len == 2U && !memcmp(read.keys[i].key, keys[32U - i], 2U));
  }
  femu_ps_buf_free(&text);
  /* Tight bounded caller arena must still parse small RTDB JSON without parser scratch consuming budget. */
  femu_arena_t tight;
  CHECK(femu_arena_init_bounded(&tight, 256U, 256U));
  femu_rtdb_json_read_t small_read;
  CHECK(femu_rtdb_json_read((const uint8_t *)"[null]", 6U, NULL, &tight, &small_read) == FEMU_RTDB_JSON_READ_OK);
  femu_arena_destroy(&tight);
  femu_arena_destroy(&arena);
}
