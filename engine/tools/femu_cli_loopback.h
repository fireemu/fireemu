#ifndef FEMU_CLI_LOOPBACK_H
#define FEMU_CLI_LOOPBACK_H
#include <stdbool.h>
#include "femu_cli_network_rules.h"
#include "femu_cli_boundary_rules.h"
#ifndef _WIN32
#include <sys/socket.h>
#include <netinet/in.h>
#endif

static inline bool sockaddr_is_loopback(const struct sockaddr *sa, socklen_t len, bool exact) {
  if (!sa || len < (socklen_t)sizeof(struct sockaddr)) return false;
  uint32_t family = femu_cli_address_shape(sa->sa_family == AF_INET, sa->sa_family == AF_INET6, len,
                                            sizeof(struct sockaddr_in), sizeof(struct sockaddr_in6), exact);
  if (family == FEMU_CLI_IPV4) {
    const struct sockaddr_in *v4 = (const void *)sa;
    return femu_cli_ipv4_loopback(ntohl(v4->sin_addr.s_addr));
  }
  if (family == FEMU_CLI_IPV6) {
    const struct sockaddr_in6 *v6 = (const void *)sa;
    return femu_cli_ipv6_loopback(v6->sin6_addr.s6_addr, 16U);
  }
  return false;
}

static inline bool femu_cli_loopback(const struct sockaddr *addr, socklen_t len) {
  return sockaddr_is_loopback(addr, len, true);
}
#endif
