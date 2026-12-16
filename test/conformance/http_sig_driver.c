#include <string.h>
#include "femu_storage_xml.h"

static bool fixture_header(void *ctx, femu_slice_t name, femu_slice_t *value) {
  const char *line = ctx;
  while (*line) {
    size_t length = 0;
    while (line[length] && line[length] != '\n') length++;
    if (length > name.len && line[name.len] == ':' && !memcmp(line, name.ptr, name.len)) {
      *value = femu_slice_from_bytes((const uint8_t *)line + name.len + 1U, length - name.len - 1U);
      return true;
    }
    line += length;
    if (*line) line++;
  }
  return false;
}

#ifndef FEMU_FIXTURE_HEADER_ONLY
#include "../../native/hosting/femu_hosting.c"
#include "femu_storage_form.h"
#include <locale.h>

int http_related(femu_slice_t body, const char *type);

static void emit(femu_slice_t s) {
  if (s.len) fwrite(s.ptr, 1, s.len, stdout);
}

int main(int argc, char **argv) {
  uint8_t input[8192], decoded[8192];
  size_t n = fread(input, 1, sizeof input, stdin);
  if (argc < 2 || n == sizeof input || ferror(stdin)) return 2;
  input[n] = 0;
  femu_slice_t body = {input, n};
  if (!strcmp(argv[1], "v4")) {
    char *fields[3], *headers = (char *)input;
    for (size_t i = 0; i < 3; i++) {
      fields[i] = headers;
      headers = strchr(headers, '\n');
      if (!headers) return 2;
      *headers++ = 0;
    }
    FILE *key = fopen("test/external/gcs-v4/public.pem", "rb");
    if (!key) return 3;
    uint8_t pem[1024];
    size_t length = fread(pem, 1, sizeof pem, key);
    fclose(key);
    femu_storage_settings_t settings = {0};
    char error[128];
    if (!femu_storage_settings_add_key(&settings, femu_slice_from_bytes(pem, length), error, sizeof error)) return 4;
    femu_arena_t arena;
    if (!femu_arena_init(&arena, 65536)) return 5;
    femu_slice_t sign, canonical;
    femu_st_verdict_t verdict = femu_storage_verify_v4(&settings, femu_slice_from_cstr(fields[0]),
        femu_slice_from_cstr(fields[1]), femu_slice_from_cstr(fields[2]), fixture_header, headers, &arena, &sign, &canonical);
    if (argc == 3 && verdict == FEMU_ST_VERDICT_VALID &&
        !femu_storage_v4_body_matches(canonical, femu_slice_from_cstr(argv[2]))) verdict = FEMU_ST_VERDICT_MISMATCH;
    puts(verdict == FEMU_ST_VERDICT_VALID ? "valid" : verdict == FEMU_ST_VERDICT_MISMATCH ? "mismatch" : "absent");
    emit(sign);
    putchar(0);
    emit(canonical);
    femu_arena_destroy(&arena);
    return 0;
  }
  if (!strcmp(argv[1], "related") && argc == 3) return http_related(body, argv[2]);
  if (!strcmp(argv[1], "date") && argc == 3) {
    if (!setlocale(LC_TIME, argv[2])) return 3;
    time_t date = 0;
    char out[64];
    if (!hosting_parse_date((char *)input, &date)) printf("invalid");
    else if (hosting_format_date(date, out)) printf("%s", out);
    else return 4;
  } else if (!strcmp(argv[1], "range") && argc == 3) {
    size_t start, len;
    int code = byte_range((char *)input, strtoul(argv[2], NULL, 10), &start, &len);
    printf("%d", code);
    if (code == 206) printf(" %zu %zu", start, start + len - 1);
  } else if (!strcmp(argv[1], "i18n") && argc == 3) {
    femu_arena_t arena;
    static femu_server_t server;
    femu_http1_req_t req;
    json config;
    if (!femu_arena_init(&arena, 4096)) return 5;
    if (femu_http1_parse_request(body, 4096, false, &req) != FEMU_WIRE_OK ||
        femu_json_parse(femu_slice_from_cstr("{\"i18n\":{\"root\":\"i18n\"}}"), &arena, &config) != FEMU_JSON_OK) return 6;
    site s = {.root = open(argv[2], O_RDONLY | O_DIRECTORY), .config = &config};
    request r = {.srv = &server, .req = &req, .arena = &arena, .site = &s};
    int fd = localized(&r, "/index.html");
    if (fd < 0) return 7;
    ssize_t got = read(fd, decoded, sizeof decoded);
    if (got < 0) return 8;
    fwrite(decoded, 1, (size_t)got, stdout);
    close(fd);
    close(s.root);
    femu_arena_destroy(&arena);
  } else if (!strcmp(argv[1], "glob") && argc == 3) {
    printf("%d", femu_hosting_match(argv[2], false, (char *)input, NULL, NULL, 0));
  } else if ((!strcmp(argv[1], "form") || !strcmp(argv[1], "form-error")) && argc == 3) {
    femu_arena_t a;
    femu_st_form_t form;
    femu_slice_t error;
    if (!femu_arena_init(&a, 4096)) return 5;
    femu_st_form_result_t rc = femu_storage_parse_form_data(femu_slice_from_cstr(argv[2]), body, &a, &form, &error);
    if (!strcmp(argv[1], "form-error")) {
      if (rc == FEMU_ST_FORM_OK) printf("ok:");
      else if (rc == FEMU_ST_FORM_REFUSED) printf("refused:");
      else { femu_arena_destroy(&a); return 5; }
      emit(error);
    } else if (rc == FEMU_ST_FORM_REFUSED) printf("invalid");
    else if (rc == FEMU_ST_FORM_OK) {
      for (size_t i = 0; i < form.count; i++) {
        emit(form.parts[i].name);
        putchar('=');
        emit(form.parts[i].value);
        putchar('\n');
      }
    }
    femu_arena_destroy(&a);
    if (rc == FEMU_ST_FORM_OOM) return 5;
  } else if (!strcmp(argv[1], "http")) {
    femu_http1_req_t r;
    if (femu_http1_parse_request_ex(body, sizeof decoded, false, true, &r) != FEMU_WIRE_OK) return 6;
    emit(r.method);
    putchar(' ');
    emit(r.target);
    printf(" %u\n", (unsigned)r.http_minor);
    for (size_t i = 0; i < r.header_count; i++) {
      emit(r.headers[i].name);
      putchar('=');
      emit(r.headers[i].value);
      putchar('\n');
    }
    if (r.body_chunked) fwrite(decoded, 1, femu_http1_dechunk(r.body, decoded), stdout);
    else emit(r.body);
  } else return 2;
  return 0;
}
#endif
