#include "../../tools/femu_cli_loopback.h"
#include <assert.h>

uint8_t nondet_byte(void);
uint32_t nondet_word(void);
socklen_t nondet_len(void);

/* The Hub accepts a longer buffer. Doctor requires the size of the selected address family. */
void proof_cliops_loopback(void) {
  socklen_t len = nondet_len();
  struct sockaddr other = {0};
  assert(!femu_cli_loopback(NULL, len));
  assert(!femu_cli_loopback(&other, len));
  assert(!sockaddr_is_loopback(&other, len, false));

  struct sockaddr_in v4 = {.sin_family = AF_INET};
  v4.sin_addr.s_addr = nondet_word();
  bool local4 = ((const unsigned char *)&v4.sin_addr.s_addr)[0] == 127U;
  const struct sockaddr *a4 = (const struct sockaddr *)&v4;
  assert(femu_cli_loopback(a4, len) == (len == sizeof(v4) && local4));
  assert(sockaddr_is_loopback(a4, len, false) == (len >= sizeof(v4) && local4));

  struct sockaddr_in6 v6 = {.sin6_family = AF_INET6};
  bool local6 = true;
  for (size_t i = 0; i < 16U; i++) {
    uint8_t byte = nondet_byte();
    v6.sin6_addr.s6_addr[i] = byte;
    local6 = local6 && byte == (i == 15U ? 1U : 0U);
  }
  const struct sockaddr *a6 = (const struct sockaddr *)&v6;
  assert(femu_cli_loopback(a6, len) == (len == sizeof(v6) && local6));
  assert(sockaddr_is_loopback(a6, len, false) == (len >= sizeof(v6) && local6));
}
