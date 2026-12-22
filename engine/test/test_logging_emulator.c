#include "femu_logging_emulator.h"
#include "femu_event_loop.h"
#include "femu_functions_control_test.h"

#ifdef FEMU_TEST_ALLOC_COUNTERS
static void log_test_worker_frames(void) {
  femu_server_t *srv = calloc(1, sizeof(*srv));
  CHECK(srv);
  femu_log_bus_t *bus = srv->services.logging = femu_log_create();
  CHECK(bus);
  const char prefix[] = "{\"type\":\"log\",\"level\":\"info\",\"message\":\"a\",\"functionName\":\"f\",\"user\":true,\"fields\":{\"x\":\"";
  /* Display, level, message, function and empty field encoding cost 20 bytes. */
  size_t limit = 1024U * 1024U - 20U;
  char *frame = malloc(sizeof(prefix) + limit + 4);
  CHECK(frame);
  memcpy(frame, prefix, sizeof(prefix) - 1);
  char *value = frame + sizeof(prefix) - 1;
  memset(value, 'x', limit + 1);
  strcpy(value + limit + 1, "\"}}");
  femu_vclock_init_frozen(&srv->clock, femu_i128_from_sec_nanos(-1, 999999999), false);
  femu_fn_test_log_frame(srv, femu_slice_from_cstr(frame));
  femu_log_subscription_t *sub = femu_log_subscribe(bus);
  CHECK(sub);
  char *json = femu_log_next(sub);
  CHECK(json && !strcmp(json, "{\"data\":{\"metadata\":{\"emulator\":{\"name\":\"functions\"}}},\"level\":\"warning\",\"message\":\"[runner log truncated: byte limit]\",\"timestamp\":0}"));
  free(json);
  strcpy(value + limit, "\"}}");
  femu_vclock_init_frozen(&srv->clock, femu_i128_from_sec_nanos(-1, 999000000), false);
  femu_fn_test_log_frame(srv, femu_slice_from_cstr(frame));
  json = femu_log_next(sub);
  CHECK(json && strlen(json) > limit && strstr(json, "\"message\":\"a\",\"timestamp\":-1}"));
  free(json);
  free(frame);
  femu_log_unsubscribe(sub);
  femu_log_destroy(bus);
  free(srv);
}
#endif

static FEMU_TEST_NOINLINE void test_logging_emulator(void) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  log_test_worker_frames();
#endif
  femu_arena_t a;
  CHECK(femu_arena_init(&a, 1024));
  femu_json_val_t fields;
  CHECK(femu_json_parse(femu_slice_from_cstr("{\"x\\n\":1,\"x\":2,\"x [sanitized 1]\":3,\"metadata\":[\"a\\tb\"]}"), &a, &fields) == FEMU_JSON_OK);
  femu_log_input_t in = {"INFO", femu_slice_from_cstr("a\033[31mb\177\302\205\342\200\256c"), 42, "functions", "hello", true, &fields};
  char *json = femu_log_bundle(&in);
  CHECK(json && strcmp(json, "{\"data\":{\"metadata\":{\"emulator\":{\"name\":\"functions\"},\"function\":{\"name\":\"hello\"},\"type\":\"USER\",\"user\":[\"ab\"]},\"x\":2,\"x [sanitized 1]\":3,\"x [sanitized 2]\":1},\"level\":\"info\",\"message\":\"abc\",\"timestamp\":42}") == 0);
  free(json);
  const char controls[] = "\000\037 ~\177\302\237\302\240\u061b\u061c\u061d\u200d\u200e\u200f\u2010\u2029\u202a\u202e\u202f\u2065\u2066\u2069\u206a\033あX";
  in.message = femu_slice_from_bytes((const uint8_t *)controls, sizeof(controls) - 1);
  json = femu_log_bundle(&in);
  CHECK(json && strstr(json, "\"message\":\" ~\302\240\u061b\u061d\u200d\u2010\u2029\u202f\u2065\u206aX\""));
  free(json);
  femu_json_val_t splats;
  CHECK(femu_json_parse(femu_slice_from_cstr("[{\"n\":1},null,{\"n\":2,\"metadata\":{\"level\":\"WARN\",\"message\":\"override\"}}]"), &a, &splats) == FEMU_JSON_OK);
  in.fields = &splats;
  json = femu_log_bundle(&in);
  CHECK(json && strstr(json, "\"n\":2") && strstr(json, "\"level\":\"warn\",\"message\":\"override\""));
  free(json);
  /* A level holding a NUL keeps its whole text. */
  CHECK(femu_json_parse(femu_slice_from_cstr("[{\"metadata\":{\"level\":\"WA\\u0000RN\",\"message\":\"m\"}}]"), &a, &splats) == FEMU_JSON_OK);
  json = femu_log_bundle(&in);
  CHECK(json && strstr(json, "\"level\":\"wa\\u0000rn\",\"message\":\"m\""));
  free(json);
  in.fields = NULL;
  femu_log_bus_t *bus = femu_log_create();
  CHECK(bus);
  for (int i = 0; i <= 1000; i++) {
    in.timestamp = i;
    femu_log_publish(bus, &in);
  }
#ifdef FEMU_TEST_ALLOC_COUNTERS
  CHECK(femu_log_debug_retained(bus) == FEMU_LOG_HISTORY_CAP);
#endif
  femu_log_subscription_t *sub = femu_log_subscribe(bus);
  CHECK(sub);
  for (int i = 1; i <= 1001; i++) {
    if (i == 1001) {
      in.timestamp = i;
      femu_log_publish(bus, &in);
    }
    char suffix[64];
    snprintf(suffix, sizeof(suffix), "\"timestamp\":%d}", i);
    json = femu_log_next(sub);
    CHECK(json && strstr(json, suffix));
    free(json);
  }
  CHECK(!femu_log_next(sub));
  /* A paused subscriber retains its snapshot even after the live ring wraps. */
  femu_log_subscription_t *paused = femu_log_subscribe(bus);
  CHECK(paused);
  for (int i = 1002; i <= 5098; i++) {
    in.timestamp = i;
    femu_log_publish(bus, &in);
  }
  for (int i = 2; i <= 1001; i++) {
    char suffix[64];
    snprintf(suffix, sizeof(suffix), "\"timestamp\":%d}", i);
    json = femu_log_next(paused);
    CHECK(json && strstr(json, suffix));
    free(json);
  }
  json = femu_log_next(paused);
  CHECK(json && strstr(json, "\"timestamp\":1003}"));
  free(json);
  femu_log_unsubscribe(paused);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  CHECK(femu_log_debug_retained(bus) == 4096);
#endif
  femu_log_unsubscribe(sub);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  CHECK(femu_log_debug_retained(bus) == FEMU_LOG_HISTORY_CAP);
#endif
  femu_log_destroy(bus);
  femu_arena_destroy(&a);
}

#include <pthread.h>
#include <poll.h>

typedef struct { femu_log_bus_t *bus; int fd, done; } log_test_client_t;

static void *log_test_server(void *arg) {
  log_test_client_t *client = arg;
  femu_log_serve(client->bus, client->fd, 1000);
  close(client->fd);
  if (client->done >= 0) close(client->done);
  return NULL;
}

static void log_test_read(int fd, void *dst, size_t n) {
  struct pollfd f = {fd, POLLIN, 0};
  while (n) {
    CHECK(poll(&f, 1, 3000) == 1);
    ssize_t count = read(fd, dst, n);
    CHECK(count > 0);
    if (count <= 0) return;
    dst = (char *)dst + count;
    n -= (size_t)count;
  }
}

static void log_test_text(int fd, const char *text) {
  uint8_t header[2];
  log_test_read(fd, header, 2);
  CHECK(header[0] == 129 && header[1] < 126);
  char payload[256] = {0};
  log_test_read(fd, payload, header[1]);
  CHECK(!strcmp(payload, text));
}

static void log_test_limits(femu_log_bus_t *bus, const char *request) {
  int peers[FEMU_LOG_CLIENT_CAP];
  for (size_t i = 0; i <= FEMU_LOG_CLIENT_CAP; i++) {
    int pair[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    CHECK(femu_set_nonblocking_cloexec(pair[1]));
    CHECK(femu_log_dispatch(bus, pair[1]) == (i < FEMU_LOG_CLIENT_CAP));
    if (i < FEMU_LOG_CLIENT_CAP) peers[i] = pair[0];
    else {
      char byte;
      CHECK(read(pair[0], &byte, 1) == 0);
      close(pair[0]);
    }
  }
  for (size_t i = 0; i < FEMU_LOG_CLIENT_CAP; i++) close(peers[i]);

  int pair[2], small = 4096;
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  CHECK(femu_set_nonblocking_cloexec(pair[1]));
  CHECK(setsockopt(pair[1], SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)) == 0);
  char large[65536];
  memset(large, 'x', sizeof(large));
  femu_log_input_t in = {"info", femu_slice_from_bytes((const uint8_t *)large, sizeof(large)), -1, NULL, NULL, false, NULL};
  femu_log_publish(bus, &in);
  CHECK(write(pair[0], request, strlen(request)) == (ssize_t)strlen(request));
  pthread_t thread;
  int done[2];
  CHECK(pipe(done) == 0);
  log_test_client_t client = {bus, pair[1], done[1]};
  CHECK(!pthread_create(&thread, NULL, log_test_server, &client));
  char status[13] = {0};
  log_test_read(pair[0], status, 12);
  CHECK(!strcmp(status, "HTTP/1.1 101"));
  struct pollfd closed = {done[0], POLLIN, 0};
  CHECK(poll(&closed, 1, 100) == 0);
  CHECK(poll(&closed, 1, 3000) == 1 && (closed.revents & POLLHUP));
  CHECK(!pthread_join(thread, NULL));
  close(done[0]);
  close(pair[0]);
}

static FEMU_TEST_NOINLINE void test_logging_websocket(void) {
  femu_log_bus_t *bus = femu_log_create();
  CHECK(bus);
  int pair[2];
  FILE *table = fopen("verification/pict/logging.tsv", "r");
  char row[128], host[24], origin[24], upgrade[24];
  CHECK(table && fgets(row, sizeof(row), table));
  while (fgets(row, sizeof(row), table)) {
    CHECK(sscanf(row, "%23s %23s %23s", host, origin, upgrade) == 3);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    char request[384];
    int n = snprintf(request, sizeof(request), "GET / HTTP/1.1\r\n%s%sUpgrade: %s\r\nSec-WebSocket-Key: test\r\n\r\n",
                     !strcmp(host, "absent") ? "" : !strcmp(host, "foreign") ? "Host: foreign\r\n" : "Host: localhost\r\n",
                     !strcmp(origin, "absent") ? "" : !strcmp(origin, "foreign") ? "Origin: http://foreign\r\n" : "Origin: https://[::1]:4400/\r\n", upgrade);
    CHECK((size_t)n < sizeof(request) && write(pair[0], request, (size_t)n) == n);
    CHECK(shutdown(pair[0], SHUT_WR) == 0);
    femu_log_serve(bus, pair[1], 1000);
    char status[13] = {0};
    log_test_read(pair[0], status, 12);
    bool forbidden = !strcmp(host, "foreign") || !strcmp(origin, "foreign");
    CHECK(!strcmp(status, !strcmp(host, "absent") ? "HTTP/1.1 400" : forbidden ? "HTTP/1.1 403" : !strcmp(upgrade, "other") ? "HTTP/1.1 400" : "HTTP/1.1 101"));
    close(pair[0]);
    close(pair[1]);
  }
  fclose(table);
  for (size_t i = 0; i < 6; i++) {
    char bad[] = "GET /path HTTP/1.1\r\nX-Test: a!b\r\nUpgrade: websocket\r\nSec-WebSocket-Key: test\r\n\r\n";
    *(i < 3 ? strchr(bad, '!') : strchr(bad, 'p')) = "\0\r\n"[i % 3];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    CHECK(write(pair[0], bad, sizeof(bad) - 1) == (ssize_t)sizeof(bad) - 1);
    CHECK(shutdown(pair[0], SHUT_WR) == 0);
    femu_log_serve(bus, pair[1], 1000);
    close(pair[1]);
    char reply[384] = {0};
    CHECK(read(pair[0], reply, sizeof(reply) - 1) > 0);
    CHECK(!strncmp(reply, "HTTP/1.1 400 Bad Request", 24) && strstr(reply, "\r\n\r\nmalformed handshake"));
    close(pair[0]);
  }
  const char *heads[] = {"GET / HTTP/1.1\r\nHost: remote.example\r\n\r\n",
                         "GET / HTTP/1.1\r\nHost: localhost\r\nOrigin: https://remote.example\r\n\r\n",
                         "GET / HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nOrigin: http://localhost\r\n\r\n",
                         "GET / HTTP/1.1\r\nHost: localhost\r\nHost: localhost\r\n\r\n"};
  for (size_t i = 0; i < 6; i++) {
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    char oversized[8193];
    memset(oversized, 'a', sizeof(oversized));
    if (i < 4) CHECK(write(pair[0], heads[i], strlen(heads[i])) == (ssize_t)strlen(heads[i]));
    if (i == 4) {
      pthread_t writer;
      log_test_client_t server = {bus, pair[1], -1};
      CHECK(!pthread_create(&writer, NULL, log_test_server, &server));
      CHECK(write(pair[0], oversized, sizeof(oversized)) == (ssize_t)sizeof(oversized));
      CHECK(!pthread_join(writer, NULL));
    } else {
      femu_log_serve(bus, pair[1], i == 5 ? 1 : 1000);
      close(pair[1]);
    }
    char status[13] = {0};
    log_test_read(pair[0], status, 12);
    CHECK(!strcmp(status, i == 3 ? "HTTP/1.1 400" : i < 4 ? "HTTP/1.1 403" : i == 4 ? "HTTP/1.1 431" : "HTTP/1.1 408"));
    close(pair[0]);
  }
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  femu_log_input_t in = {"info", femu_slice_from_cstr("old"), -1, NULL, NULL, false, NULL};
  femu_log_publish(bus, &in);
  log_test_client_t client = {bus, pair[1], -1};
  pthread_t thread;
  CHECK(!pthread_create(&thread, NULL, log_test_server, &client));
  const char request[] = "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
  CHECK(write(pair[0], request, sizeof(request) - 1) == (ssize_t)sizeof(request) - 1);
  char response[256] = {0};
  for (size_t i = 0; i < sizeof(response) - 1 && !strstr(response, "\r\n\r\n"); i++) log_test_read(pair[0], response + i, 1);
  CHECK(strstr(response, "101 Switching Protocols") && strstr(response, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
  log_test_text(pair[0], "{\"data\":{},\"level\":\"info\",\"message\":\"old\",\"timestamp\":-1}");
  in.message = femu_slice_from_cstr("new");
  femu_log_publish(bus, &in);
  log_test_text(pair[0], "{\"data\":{},\"level\":\"info\",\"message\":\"new\",\"timestamp\":-1}");
  uint8_t controls[] = {137,129,1,2,3,4,64,136,128,1,2,3,4};
  CHECK(write(pair[0], controls, sizeof(controls)) == (ssize_t)sizeof(controls));
  uint8_t reply[7], expected[] = {138,1,65,136,2,3,232};
  log_test_read(pair[0], reply, sizeof(reply));
  CHECK(!memcmp(reply, expected, sizeof(reply)));
  close(pair[0]);
  CHECK(!pthread_join(thread, NULL));
  log_test_limits(bus, request);
  femu_log_destroy(bus);
}
