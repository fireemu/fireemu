#ifndef FEMU_CLI_LOOPBACK_H
#define FEMU_CLI_LOOPBACK_H
#include <stdbool.h>
#include <sys/socket.h>
#include <netinet/in.h>

static inline bool femu_cli_loopback(const struct sockaddr *addr, socklen_t len) {
  if (!addr || len < sizeof(struct sockaddr))
    return false;
  if (addr->sa_family == AF_INET && len == sizeof(struct sockaddr_in))
    return (ntohl(((const struct sockaddr_in *)addr)->sin_addr.s_addr) >> 24) == 127;
  if (addr->sa_family == AF_INET6 && len == sizeof(struct sockaddr_in6))
    return IN6_IS_ADDR_LOOPBACK(&((const struct sockaddr_in6 *)addr)->sin6_addr);
  return false;
}
#endif
