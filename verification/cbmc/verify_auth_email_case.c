#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_auth.c"

/* Use an exact allocation or fail it. The tested routine makes only one arena request. */
static bool fail_allocation;
static size_t allocated;
void *femu_arena_alloc_aligned(femu_arena_t *arena, size_t size, size_t align) {
  (void)arena;
  assert(align == 8U);
  allocated = size;
  if (fail_allocation) return NULL;
  void *p = malloc(size);
#ifdef __CPROVER__
  if (p == NULL) fail_allocation = true;
#else
  assert(p != NULL);
#endif
  return p;
}

static void check_key(const char *input, const char *expected) {
  femu_slice_t email = femu_slice_from_cstr(input);
  femu_slice_t key = auth_email_key(NULL, email);
  if (fail_allocation) {
    assert(key.ptr == NULL && key.len == 0U);
    return;
  }
  assert(key.ptr != NULL);
  assert(key.len == 6U + strlen(expected));
  assert(memcmp(key.ptr, "email/", 6U) == 0);
  assert(femu_slice_eq(auth_stored_email(key), femu_slice_from_cstr(expected)));
  free((void *)key.ptr);
}

#ifdef __CPROVER__
bool nondet_bool(void);
size_t nondet_size(void);
uint32_t nondet_u32(void);

void proof_auth_email_case(void) {
  size_t n = nondet_size();
  bool ascii = nondet_bool();
  size_t cap = femu_auth_email_capacity(n, ascii, SIZE_MAX);
  size_t extra = ascii ? 0U : n / 2U;
  assert((cap == 0U) == (n > SIZE_MAX - 6U - extra));
  if (cap != 0U) assert(cap == n + extra + 6U);
  const uint32_t ends[] = {5U, 13U, 29U};
  uint32_t key = nondet_u32();
  assert(femu_auth_email_bound(ends, 3U, key) == (key <= 5U ? 0U : key <= 13U ? 1U : key <= 29U ? 2U : 3U));
  assert(femu_auth_email_equal(femu_slice_from_cstr("A"), femu_slice_from_cstr("a")));
  fail_allocation = nondet_bool();
  if (nondet_bool()) check_key("İ", "i\xCC\x87");
  else if (nondet_bool()) check_key("K", "k");
  else if (nondet_bool()) check_key("AΣ", "aς");
  else check_key("A@X", "a@x");
}
#else
/* Exercise the same assertions in a small executable for C mutation replay. */
int main(void) {
  assert(femu_auth_email_capacity(SIZE_MAX, false, SIZE_MAX) == 0U);
  assert(femu_auth_email_capacity(SIZE_MAX - 6U, true, SIZE_MAX) == SIZE_MAX);
  assert(femu_auth_email_capacity(2U, false, 9U) == 9U);
  assert(femu_auth_email_capacity(2U, false, 8U) == 0U);
  assert(femu_auth_email_capacity(3U, true, 8U) == 0U);
  check_key("", "");
  check_key("@A[Z", "@a[z");
  assert(allocated == 10U);
  check_key("\x7F@", "\x7F@");
  assert(allocated == 8U);
  assert(auth_email_key(NULL, femu_slice_from_cstr("\x80")).ptr == NULL);
  const uint8_t exact[] = {'A', '@', 'X'};
  femu_slice_t canonical = auth_email_key(NULL, femu_slice_from_bytes(exact, sizeof(exact)));
  assert(femu_slice_eq(canonical, femu_slice_from_cstr("email/a@x")));
  free((void *)canonical.ptr);
  check_key("ÁΣB", "áσb");
  check_key("AΣ\U000E0100B", "aσ\U000E0100b");
  check_key("¿", "¿");
  const uint32_t ends[] = {5U, 13U, 29U};
  assert(femu_auth_email_bound(ends, 3U, 6U) == 1U);
  assert(femu_auth_email_bound(ends, 3U, 13U) == 1U);
  const uint8_t partial[] = {'A', 0xCEU, 0xA3U, 'B'};
  assert(!femu_email_followed_by_cased(femu_slice_from_bytes(partial, 3U), 3U));
  assert(!femu_auth_email_equal(femu_slice_from_cstr("\x80"), femu_slice_from_cstr("\x80")));
  check_key("İ", "i\xCC\x87");
  check_key("K", "k");
  check_key("AΣ", "aς");
  check_key("AΣ'\xCC\x87", "aς'\xCC\x87");
  check_key("Á'Σ'B", "á'σ'b");
  check_key("ΣΣΣ", "σσς");
  check_key("A-Σ", "a-σ");
  check_key("AΣ母", "aς母");
  check_key("AΣ\xF4\x8F\xBF\xBF", "aς\xF4\x8F\xBF\xBF");
  check_key("𐐀Σ@example.test", "𐐨ς@example.test");
  assert(femu_auth_email_equal(femu_slice_from_cstr("İ"), femu_slice_from_cstr("i\xCC\x87")));
  assert(!femu_auth_email_equal(femu_slice_from_cstr("İ"), femu_slice_from_cstr("i")));
  assert(!femu_auth_email_equal(femu_slice_from_cstr("ẞ"), femu_slice_from_cstr("ss")));
  assert(!femu_auth_email_equal(femu_slice_from_cstr("\xFF"), femu_slice_from_cstr("\xFF")));
  fail_allocation = true;
  check_key("İ", "");
  check_key("A", "");
  return 0;
}
#endif
