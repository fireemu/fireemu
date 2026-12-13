#include "femu_logging_emulator.h"

static FEMU_TEST_NOINLINE void test_logging_emulator(void) {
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
  in.fields = NULL;
  femu_log_bus_t *bus = femu_log_create();
  CHECK(bus);
  for (int i = 0; i <= 1000; i++) {
    in.timestamp = i;
    femu_log_publish(bus, &in);
  }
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
  femu_log_unsubscribe(sub);
  femu_log_destroy(bus);
  femu_arena_destroy(&a);
}

#include <pthread.h>
#include <poll.h>

typedef struct { femu_log_bus_t *bus; int fd; } log_test_client_t;

static void *log_test_server(void *arg) {
  log_test_client_t *client = arg;
  femu_log_serve(client->bus, client->fd, 1000);
  close(client->fd);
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
    CHECK(!strcmp(status, forbidden ? "HTTP/1.1 403" : !strcmp(upgrade, "other") ? "HTTP/1.1 400" : "HTTP/1.1 101"));
    close(pair[0]);
    close(pair[1]);
  }
  fclose(table);
  const char *heads[] = {"GET / HTTP/1.1\r\nHost: remote.example\r\n\r\n",
                         "GET / HTTP/1.1\r\nOrigin: https://remote.example\r\n\r\n",
                         "GET / HTTP/1.1\r\nOrigin: http://localhost\r\nOrigin: http://localhost\r\n\r\n",
                         "GET / HTTP/1.1\r\nHost: localhost\r\nHost: localhost\r\n\r\n"};
  for (size_t i = 0; i < 6; i++) {
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    char oversized[8193];
    memset(oversized, 'a', sizeof(oversized));
    if (i < 4) CHECK(write(pair[0], heads[i], strlen(heads[i])) == (ssize_t)strlen(heads[i]));
    if (i == 4) {
      pthread_t writer;
      log_test_client_t server = {bus, pair[1]};
      CHECK(!pthread_create(&writer, NULL, log_test_server, &server));
      CHECK(write(pair[0], oversized, sizeof(oversized)) == (ssize_t)sizeof(oversized));
      CHECK(!pthread_join(writer, NULL));
    } else {
      femu_log_serve(bus, pair[1], i == 5 ? 1 : 1000);
      close(pair[1]);
    }
    char status[13] = {0};
    log_test_read(pair[0], status, 12);
    CHECK(!strcmp(status, i < 4 ? "HTTP/1.1 403" : i == 4 ? "HTTP/1.1 431" : "HTTP/1.1 408"));
    close(pair[0]);
  }
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  femu_log_input_t in = {"info", femu_slice_from_cstr("old"), 1, NULL, NULL, false, NULL};
  femu_log_publish(bus, &in);
  log_test_client_t client = {bus, pair[1]};
  pthread_t thread;
  CHECK(!pthread_create(&thread, NULL, log_test_server, &client));
  const char request[] = "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
  CHECK(write(pair[0], request, sizeof(request) - 1) == (ssize_t)sizeof(request) - 1);
  char response[256] = {0};
  for (size_t i = 0; i < sizeof(response) - 1 && !strstr(response, "\r\n\r\n"); i++) log_test_read(pair[0], response + i, 1);
  CHECK(strstr(response, "101 Switching Protocols") && strstr(response, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
  log_test_text(pair[0], "{\"data\":{},\"level\":\"info\",\"message\":\"old\",\"timestamp\":1}");
  in.message = femu_slice_from_cstr("new");
  femu_log_publish(bus, &in);
  log_test_text(pair[0], "{\"data\":{},\"level\":\"info\",\"message\":\"new\",\"timestamp\":1}");
  uint8_t controls[] = {137,129,1,2,3,4,64,136,128,1,2,3,4};
  CHECK(write(pair[0], controls, sizeof(controls)) == (ssize_t)sizeof(controls));
  uint8_t reply[7], expected[] = {138,1,65,136,2,3,232};
  log_test_read(pair[0], reply, sizeof(reply));
  CHECK(!memcmp(reply, expected, sizeof(reply)));
  close(pair[0]);
  CHECK(!pthread_join(thread, NULL));
  femu_log_destroy(bus);
}
