#include <assert.h>
#include "femu_functions_runtime.c"

size_t nondet_size(void);
char nondet_char(void);
bool nondet_bool(void);

/* Verify the runtime buffer, including the NUL terminator, on a live four-byte allocation. */
void proof_fn_runtime_buffer(void) {
  fn_dynbuf_t b;
  fn_db_init(&b, 4U);
  assert(b.len == 0U);
  if (b.oom) {
    assert(b.buf == NULL && b.cap == 0U);
    assert(!fn_db_reserve(&b, 1U));
  } else {
    assert(b.buf != NULL && b.cap == 4U && b.buf[0] == '\0');
    char prefix = nondet_char();
    fn_db_append(&b, &prefix, 1U);
    assert(!b.oom && b.len == 1U && b.buf[0] == prefix && b.buf[1] == '\0');
    char *prior = b.buf;
    if (nondet_bool()) {
      assert(!fn_db_reserve(&b, SIZE_MAX));
      assert(b.oom && b.buf == prior && b.cap == 4U);
    } else {
      size_t n = nondet_size();
      __CPROVER_assume(n > 0U && n <= 4U);
      char data[4] = {nondet_char(), nondet_char(), nondet_char(), nondet_char()};
      fn_db_append(&b, data, n);
      if (b.oom) {
        assert(n > 2U && b.buf == prior && b.cap == 4U);
      } else {
        assert(b.len == 1U + n && b.cap == (n <= 2U ? 4U : 8U));
        for (size_t i = 0U; i < n; ++i) assert(b.buf[1U + i] == data[i]);
        assert(b.buf[b.len] == '\0');
      }
    }
    assert(b.buf[0] == prefix);
    if (b.oom) {
      assert(!fn_db_reserve(&b, 1U));
      assert(b.len == 1U && b.buf[1] == '\0');
    }
  }
  fn_db_free(&b);
  assert(b.buf == NULL && b.cap == 0U && b.len == 0U);
}
