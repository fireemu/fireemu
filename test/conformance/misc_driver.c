/* Conformance driver for small parsers, answering in the same line format as tools/conformance-oracle (misc_ref.rs):
 *   time: P HEX  femu_parse_rfc3339, then femu_format_rfc3339 both ways: "ok <nanos> <rfc3339|E> <protobuf|E>" or
 *                "err <offset> <expected>"
 *         F N    femu_format_rfc3339 of N nanoseconds: "<rfc3339|E> <protobuf|E>"
 *   glob: V HEX  femu_st_glob_refusal: "ok" or "err <message>"
 *         M HEX HEX  femu_st_glob_matches of the pattern and the name: "0" or "1"
 *   urls: I HEX (IdP scheme), A HEX (push URI), H HEX (host without port), G HEX (normalized name or -),
 *         T (signed and fixture continuation tag lengths)
 *   xml:  X HEX  femu_storage_xml_escape, in hex
 * test/conformance/compare_misc.py compares the answers with the reference's. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_clock.h"
#include "femu_storage_glob.h"
#include "femu_storage_xml.h"
#include "femu_calendar_zone.h"
#include "femu_tzdb_bundle.h"
#include "femu_storage_disposition.h"
#include "femu_wire.h"
#include "femu_auth_internal.h"
#include "femu_host_guard.h"
#include "femu_ps_pb_delivery.h"

static size_t unhex(const char *s, uint8_t *out) {
  size_t n = 0;
  if (s[0] == '-' || (s[0] == 'E' && (s[1] == ' ' || s[1] == '\0'))) return 0;
  for (; s[0] != '\0' && s[1] != '\0' && s[0] != ' '; s += 2) {
    unsigned v;
    if (sscanf(s, "%2x", &v) != 1) break;
    out[n++] = (uint8_t)v;
  }
  return n;
}

static void put_i128(__int128 v) {
  char tmp[48];
  size_t n = 0;
  bool neg = v < 0;
  unsigned __int128 u = neg ? (unsigned __int128)0 - (unsigned __int128)v : (unsigned __int128)v;
  do {
    tmp[n++] = (char)('0' + (int)(u % 10U));
    u /= 10U;
  } while (u != 0U);
  if (neg) putchar('-');
  while (n > 0) putchar(tmp[--n]);
}

static void put_formats(femu_i128_t t) {
  char buf[FEMU_RFC3339_MAX_BYTES];
  size_t len = 0;
  for (int proto = 0; proto < 2; proto++) {
    if (proto) putchar(' ');
    if (femu_format_rfc3339(t, proto != 0, buf, &len) == FEMU_CLOCK_OK) fwrite(buf, 1, len, stdout);
    else putchar('E');
  }
}

static __int128 parse_i128(const char *s) {
  bool neg = *s == '-';
  if (neg) s++;
  __int128 v = 0;
  for (; *s >= '0' && *s <= '9'; s++) v = v * 10 + (*s - '0') * (neg ? -1 : 1);
  return v;
}

int main(int argc, char **argv) {
  if (argc != 2 || (strcmp(argv[1], "time") != 0 && strcmp(argv[1], "glob") != 0 && strcmp(argv[1], "xml") != 0 &&
                    strcmp(argv[1], "tz") != 0 && strcmp(argv[1], "disposition") != 0 && strcmp(argv[1], "origin") != 0 &&
                    strcmp(argv[1], "urls") != 0)) {
    fprintf(stderr, "usage: misc_driver time|glob|xml|tz|disposition|origin|urls\n");
    return 2;
  }
  /* Allow hex input on both sides of the http crate's 65534-byte URI limit. */
  static char line[1U << 18];
  static uint8_t a[1U << 17], b[1U << 17];
  while (fgets(line, sizeof(line), stdin) != NULL) {
    line[strcspn(line, "\n")] = '\0';
    if (line[0] == '\0') continue;
    if (line[0] == 'P') {
      size_t n = unhex(line + 2, a);
      femu_i128_t t;
      size_t off = 0;
      femu_slice_t in = femu_slice_from_bytes(a, n);
      if (femu_parse_rfc3339(in, &t, &off) == FEMU_CLOCK_OK) {
        printf("ok ");
        put_i128(femu_i128_to_native(t));
        putchar(' ');
        put_formats(t);
      } else {
        printf("err %zu %s", off, femu_rfc3339_expected(in, off));
      }
    } else if (line[0] == 'F') {
      __int128 v = parse_i128(line + 2);
      femu_i128_t t = {(int64_t)(v >> 64), (uint64_t)v};
      put_formats(t);
    } else if (line[0] == 'V') {
      size_t n = unhex(line + 2, a);
      char msg[1024];
      if (femu_st_glob_refusal(femu_slice_from_bytes(a, n), msg, sizeof(msg))) printf("err %s", msg);
      else printf("ok");
    } else if (line[0] == 'X') {
      size_t n = unhex(line + 2, a);
      femu_arena_t arena;
      if (!femu_arena_init(&arena, 4096U)) return 1;
      femu_slice_t out = femu_storage_xml_escape(femu_slice_from_bytes(a, n), &arena);
      if (out.len == 0U) putchar('-');
      for (size_t i = 0; i < out.len; i++) printf("%02x", out.ptr[i]);
      femu_arena_destroy(&arena);
    } else if (line[0] == 'N') {
      /* N: the bundled release and every zone name. */
      printf("%s", femu_tzdb_version);
      for (size_t i = 0; i < femu_tzdb_zone_count(); i++) printf(" %s", femu_tzdb_zone_name(i));
    } else if (line[0] == 'B') {
      /* B <zone>: the bundled TZif bytes. */
      const uint8_t *tzif = NULL;
      size_t n = 0;
      if (!femu_tzdb_lookup(line + 2, &tzif, &n)) printf("-");
      for (size_t i = 0; i < n; i++) printf("%02x", tzif[i]);
    } else if (line[0] == 'L' || line[0] == 'U') {
      /* L <zone> <utc seconds>: local seconds. U <zone> <local seconds>: UTC seconds (earlier of a repeated time,
       * a skipped time carried forward by the gap). */
      char *sp = strchr(line + 2, ' ');
      if (sp == NULL) return 2;
      *sp = '\0';
      femu_fn_schedule_t zone;
      memset(&zone, 0, sizeof(zone));
      if (!femu_calendar_zone_open(line + 2, &zone)) {
        printf("nozone");
      } else {
        long long t = strtoll(sp + 1, NULL, 10);
        printf("%lld", (long long)(line[0] == 'L' ? femu_calendar_local(&zone, t) : femu_calendar_utc(&zone, t)));
      }
    } else if (line[0] == 'D' || line[0] == 'R') {
      /* D <hex name>: the stored default. R <hex stored|-|E> <hex name>: the read header (- none stored, E an
       * empty stored value). Hex out, - when empty. */
      femu_arena_t arena;
      if (!femu_arena_init(&arena, 4096U)) return 1;
      femu_slice_t out = femu_slice_from_cstr("");
      bool ok = true;
      if (line[0] == 'D') {
        size_t n = unhex(line + 2, a);
        out = femu_storage_default_disposition(&arena, femu_slice_from_bytes(a, n));
      } else {
        size_t ns = unhex(line + 2, a);
        const char *sp = strchr(line + 2, ' ');
        size_t nn = sp == NULL ? 0 : unhex(sp + 1, b);
        bool has_stored = line[2] != '-';
        ok = femu_storage_read_disposition(&arena, has_stored, femu_slice_from_bytes(a, ns), femu_slice_from_bytes(b, nn),
                                           &out);
      }
      if (!ok) printf("oom");
      else if (out.len == 0U) putchar('-');
      for (size_t i = 0; ok && i < out.len; i++) printf("%02x", out.ptr[i]);
      femu_arena_destroy(&arena);
    } else if (line[0] == 'T') {
      printf("%zu %zu", oidc_authority_len(FEMU_OIDC_AUTHORITY_SIGNED), oidc_authority_len(FEMU_OIDC_AUTHORITY_FIXTURE));
    } else if (strchr("IAHG", line[0]) != NULL && strcmp(argv[1], "urls") == 0) {
      size_t n = unhex(line + 2, a);
      femu_slice_t input = femu_slice_from_bytes(a, n);
      if (line[0] == 'I') {
        printf("%d", femu_auth_uri_absolute(input.ptr, input.len));
      } else if (line[0] == 'A') {
        printf("%d", femu_ps_pb_push_endpoint_is_http_uri(input));
      } else {
        char name[FEMU_HOST_MAX_NAME_BYTES + 1U];
        size_t len;
        if (line[0] == 'H') {
          femu_slice_t host = femu_storage_host_without_port(input);
          for (size_t i = 0; i < host.len; i++) printf("%02x", host.ptr[i]);
        } else if (femu_host_normalize_name(a, n, name, sizeof(name), &len)) {
          for (size_t i = 0; i < len; i++) printf("%02x", (unsigned char)name[i]);
        } else {
          putchar('-');
        }
      }
    } else if (line[0] == 'O') {
      /* O <hex origin>: 1 when femu_origin_is_loopback admits it as a browser origin, else 0. */
      size_t n = unhex(line + 2, a);
      printf("%d", femu_origin_is_loopback(femu_slice_from_bytes(a, n)) ? 1 : 0);
    } else if (line[0] == 'M') {
      size_t np = unhex(line + 2, a);
      const char *sp = strchr(line + 2, ' ');
      size_t nn = sp == NULL ? 0 : unhex(sp + 1, b);
      femu_arena_t arena;
      femu_st_glob_t g;
      if (!femu_arena_init(&arena, 4096U) || !femu_st_glob_compile(femu_slice_from_bytes(a, np), &arena, &g)) {
        printf("oom");
      } else {
        printf("%d", femu_st_glob_matches(&g, femu_slice_from_bytes(b, nn)) ? 1 : 0);
      }
      femu_arena_destroy(&arena);
    }
    putchar('\n');
    fflush(stdout); /* compare_tz.py talks to the driver line by line through a pipe */
  }
  return 0;
}
