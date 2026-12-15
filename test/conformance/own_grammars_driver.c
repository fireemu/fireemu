#include <stdint.h>
#include <stdio.h>
#include <string.h>

void own_auth(const uint8_t *, size_t);
void own_event(const uint8_t *, size_t);
void own_rtdb(const uint8_t *, size_t);

int main(int argc, char **argv) {
  if (argc != 2) return 2;
  void (*parse)(const uint8_t *, size_t) = NULL;
  if (!strcmp(argv[1], "auth")) parse = own_auth;
  if (!strcmp(argv[1], "event")) parse = own_event;
  if (!strcmp(argv[1], "rtdb")) parse = own_rtdb;
  if (!parse) return 2;
  char line[65538];
  uint8_t bytes[32768];
  const char *digits = "0123456789abcdef";
  while (fgets(line, sizeof line, stdin)) {
    size_t n = strcspn(line, "\n");
    if (line[n] != '\n' || n % 2) return 2;
    for (size_t i = 0; i < n; i += 2) {
      const char *hi = strchr(digits, line[i]);
      const char *lo = strchr(digits, line[i + 1]);
      if (!hi || !lo) return 2;
      bytes[i / 2] = (uint8_t)((hi - digits) * 16 + (lo - digits));
    }
    parse(bytes, n / 2);
  }
  return ferror(stdin) || fflush(stdout) != 0;
}
