/* Minimal RFC 6455 WebSocket echo server driven directly by native/wire/femu_ws.c for the
 * Autobahn TestSuite (wstest -m fuzzingclient). Built for Linux inside scripts/conformance-ws-autobahn.sh
 * and executed inside a disposable sbx vault microVM alongside crossbario/autobahn-testsuite. */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "femu_ws.h"

#define WS_MAX_MESSAGE (20U * 1024U * 1024U)
#define WS_MAX_BUF     (24U * 1024U * 1024U)

static bool send_all(int fd, const uint8_t *buf, size_t len) {
  size_t off = 0U;
  while (off < len) {
    ssize_t n = send(fd, buf + off, len - off, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    off += (size_t)n;
  }
  return true;
}

static bool send_ws_frame(int fd, uint8_t opcode, const uint8_t *payload, size_t len) {
  uint8_t hdr[FEMU_WS_MAX_SERVER_HEADER];
  size_t hlen = femu_ws_encode_header(hdr, sizeof(hdr), opcode, (uint64_t)len);
  if (!send_all(fd, hdr, hlen)) return false;
  if (len > 0U && !send_all(fd, payload, len)) return false;
  return true;
}

static bool send_close(int fd, bool has_code, uint16_t code) {
  if (!has_code) return send_ws_frame(fd, FEMU_WS_OP_CLOSE, NULL, 0U);
  uint8_t body[2];
  body[0] = (uint8_t)(code >> 8);
  body[1] = (uint8_t)(code & 0xFFU);
  return send_ws_frame(fd, FEMU_WS_OP_CLOSE, body, 2U);
}

static bool find_ws_key(const uint8_t *hdr, size_t hdr_len, femu_slice_t *out_key) {
  static const char kName[] = "sec-websocket-key";
  const size_t kLen = sizeof(kName) - 1U;
  size_t pos = 0U;
  while (pos < hdr_len) {
    const uint8_t *eol = memchr(hdr + pos, '\n', hdr_len - pos);
    size_t line_end = eol ? (size_t)(eol - hdr) : hdr_len;
    size_t trim_end = line_end;
    if (trim_end > pos && hdr[trim_end - 1U] == '\r') trim_end--;
    if (trim_end - pos > kLen && hdr[pos + kLen] == ':') {
      bool match = true;
      for (size_t i = 0U; i < kLen; i++) {
        if (tolower((unsigned char)hdr[pos + i]) != (unsigned char)kName[i]) {
          match = false;
          break;
        }
      }
      if (match) {
        size_t val_start = pos + kLen + 1U;
        while (val_start < trim_end && (hdr[val_start] == ' ' || hdr[val_start] == '\t')) val_start++;
        out_key->ptr = hdr + val_start;
        out_key->len = trim_end - val_start;
        return true;
      }
    }
    pos = eol ? line_end + 1U : hdr_len;
  }
  return false;
}

static void handle_client(int fd) {
  int one = 1;
  (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

  size_t cap = 65536U;
  size_t len = 0U;
  uint8_t *buf = malloc(cap);
  if (buf == NULL) return;

  /* 1. Read HTTP Upgrade request until \r\n\r\n. */
  size_t hdr_end = 0U;
  while (hdr_end == 0U) {
    if (len >= 16384U) {
      free(buf);
      return;
    }
    ssize_t n = recv(fd, buf + len, cap - len, 0);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      free(buf);
      return;
    }
    len += (size_t)n;
    for (size_t i = 0U; i + 4U <= len; i++) {
      if (buf[i] == '\r' && buf[i + 1U] == '\n' && buf[i + 2U] == '\r' && buf[i + 3U] == '\n') {
        hdr_end = i + 4U;
        break;
      }
    }
  }

  femu_slice_t key;
  char accept[FEMU_WS_ACCEPT_KEY_CHARS + 1U];
  if (!find_ws_key(buf, hdr_end, &key) || !femu_ws_accept_key(key, accept)) {
    static const char kBad[] = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    (void)send_all(fd, (const uint8_t *)kBad, sizeof(kBad) - 1U);
    free(buf);
    return;
  }

  char resp[256];
  int rlen = snprintf(
      resp,
      sizeof(resp),
      "HTTP/1.1 101 Switching Protocols\r\n"
      "Upgrade: websocket\r\n"
      "Connection: Upgrade\r\n"
      "Sec-WebSocket-Accept: %s\r\n\r\n",
      accept);
  if (rlen <= 0 || !send_all(fd, (const uint8_t *)resp, (size_t)rlen)) {
    free(buf);
    return;
  }

  /* Shift any pipelined WebSocket bytes to the front of buf. */
  if (len > hdr_end) memmove(buf, buf + hdr_end, len - hdr_end);
  len -= hdr_end;

  /* 2. Frame decode + message reassembly loop (mirrors femu_product_port.c / websocket.rs). */
  femu_ws_assembler_t a;
  femu_ws_assembler_init(&a, WS_MAX_MESSAGE);

  bool done = false;
  while (!done) {
    size_t off = 0U;
    while (off < len) {
      femu_ws_frame_t fr;
      femu_ws_status_t st = femu_ws_decode_frame(buf + off, len - off, WS_MAX_MESSAGE, &fr);
      if (st == FEMU_WS_NEED_MORE) break;
      if (st != FEMU_WS_OK) {
        (void)send_close(fd, true, femu_ws_close_code_for(st));
        done = true;
        break;
      }
      off += fr.consumed;
      femu_ws_message_t m;
      st = femu_ws_assembler_push(&a, fr.fin, fr.opcode, fr.payload, &m);
      if (st != FEMU_WS_OK) {
        (void)send_close(fd, true, femu_ws_close_code_for(st));
        done = true;
        break;
      }
      if (m.kind == FEMU_WS_MSG_NONE) continue;
      if (m.kind == FEMU_WS_MSG_TEXT) {
        if (!send_ws_frame(fd, FEMU_WS_OP_TEXT, m.payload.ptr, m.payload.len)) {
          done = true;
          break;
        }
      } else if (m.kind == FEMU_WS_MSG_BINARY) {
        if (!send_ws_frame(fd, FEMU_WS_OP_BINARY, m.payload.ptr, m.payload.len)) {
          done = true;
          break;
        }
      } else if (m.kind == FEMU_WS_MSG_PING) {
        if (!send_ws_frame(fd, FEMU_WS_OP_PONG, m.payload.ptr, m.payload.len)) {
          done = true;
          break;
        }
      } else if (m.kind == FEMU_WS_MSG_CLOSE) {
        (void)send_close(fd, m.has_close_code, m.close_code);
        done = true;
        break;
      }
    }
    if (done) break;
    if (off > 0U) {
      if (len > off) memmove(buf, buf + off, len - off);
      len -= off;
    }
    if (len == cap) {
      if (cap >= WS_MAX_BUF) {
        (void)send_close(fd, true, FEMU_WS_CLOSE_TOO_BIG);
        break;
      }
      size_t new_cap = cap * 2U;
      if (new_cap > WS_MAX_BUF) new_cap = WS_MAX_BUF;
      uint8_t *nb = realloc(buf, new_cap);
      if (nb == NULL) break;
      buf = nb;
      cap = new_cap;
    }
    ssize_t n = recv(fd, buf + len, cap - len, 0);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      break;
    }
    len += (size_t)n;
  }

  femu_ws_assembler_destroy(&a);
  free(buf);
  (void)shutdown(fd, SHUT_WR);
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  int port = argc >= 2 ? atoi(argv[1]) : 9001;
  int srv = socket(AF_INET, SOCK_STREAM, 0);
  if (srv < 0) {
    perror("socket");
    return 1;
  }
  int one = 1;
  (void)setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons((uint16_t)port);
  if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    perror("bind");
    close(srv);
    return 1;
  }
  if (listen(srv, 16) != 0) {
    perror("listen");
    close(srv);
    return 1;
  }
  printf("READY %d\n", port);
  fflush(stdout);

  for (;;) {
    int cfd = accept(srv, NULL, NULL);
    if (cfd < 0) {
      if (errno == EINTR) continue;
      break;
    }
    handle_client(cfd);
    close(cfd);
  }
  close(srv);
  return 0;
}
