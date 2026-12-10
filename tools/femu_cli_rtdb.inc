/* `femu_cli diff-rtdb`: the C side of the Realtime Database differential oracle (tools/diff-oracle/src/rtdb.rs).
   tools/femu_cli.c includes this file. One request per stdin line, tab-separated, byte strings in hex; one answer per
   line:

     K <a> <b>                 -> <validate a> <int a|-> <validate b> <int b|-> <name_compare> <utf16_cmp>
     P <text>                  -> <err> [<display hex> <depth> <byte_len> <is_info> <is_priority>]
     J <base> <relative>       -> the same for femu_rtdb_path_join_parse (the base must parse)
     N <num> <num>             -> <cmp> <same_form> <increment>
     G <time> <12 digits hex> <rng> <times, comma-separated>   -> <current> <ids, comma-separated>
     S <sv> <extra key|-> <existing> <now>                     -> <err> [<num>]
     D <path> <path>...        -> the status of an update of every path to a number at the root
     R <pattern> <0|1>         -> the admission of a regular-expression literal of rules, read without regard to case
                                  for 1 (rt12b_admit, test/rtdb12b/femu_rtdb_regex_probe.h): ok, resource, case-range,
                                  grammar, invariant, limit, encoding, oom or unknown
     @<script line>            -> the answer of the tree script (native/rtdb/femu_rtdb_script.h), one tree for
                                  the whole run
     %<script line>            -> the answer of the hash and query script (native/rtdb/femu_rtdb_query_script.h)
                                  over the same tree
     &<script line>            -> the answer of the JSON script (native/rtdb/femu_rtdb_json_script.h)

   A number is `i:<decimal>` or `d:<IEEE-754 bits, hex>`. The `.sv` value <sv> is `n` (null), `b` (bool), `a`
   (array), `t:<hex>` (a string), `v:<num>` (a number) or `o:<members>:<increment kind>[:<num>]` (an object; the
   increment kind is `-` for no member `increment`, or one of n b t a o v). <existing> is `-` (nothing), `s` (a
   string) or a number. */

#include "femu_rtdb_key.h"
#include "femu_rtdb_number.h"
#include "femu_rtdb_path.h"
#include "femu_rtdb_push_id.h"
#include "femu_rtdb_query_script.h"
#include "../test/rtdb12b/femu_rtdb_regex_probe.h"
#include "femu_rtdb_json_script.h"

/* One line of the JSON script (the reader, the renderer, the body decoding). */
static bool rtdb_json_script_answer(char *line) {
  femu_rtdb_json_script_out_t out = {NULL, 0U, 0U, false};
  femu_rtdb_json_script_puts(&out, "");
  femu_rtdb_json_script_line(line, &out);
  bool ok = !out.failed && out.text != NULL;
  if (ok) printf("%s\n", out.text);
  free(out.text);
  return ok;
}
#include "femu_rtdb_script.h"
#include "femu_rtdb_server_value.h"
#include "femu_cli_rtdb_rules.inc"

static bool rtdb_hex_arg(const char *hex, uint8_t *out, size_t cap, size_t *len) {
  return decode_hex(hex, strlen(hex), out, cap, len);
}

static bool rtdb_parse_number(const char *text, femu_rtdb_number_t *out) {
  if (text[0] == 'i' && text[1] == ':') {
    *out = femu_rtdb_number_int(strtoll(text + 2, NULL, 10));
    return true;
  }
  if (text[0] == 'd' && text[1] == ':') {
    uint64_t bits = strtoull(text + 2, NULL, 16);
    double d;
    memcpy(&d, &bits, sizeof(d));
    return femu_rtdb_number_from_f64(d, out);
  }
  return false;
}

static void rtdb_print_number(femu_rtdb_number_t n) {
  if (!n.is_double) {
    printf("i:%" PRId64, n.i);
    return;
  }
  uint64_t bits;
  memcpy(&bits, &n.d, sizeof(bits));
  printf("d:%016" PRIx64, bits);
}

static void rtdb_print_hex(const uint8_t *bytes, size_t len) {
  for (size_t i = 0U; i < len; i++) printf("%02x", bytes[i]);
}

static void rtdb_print_path_result(femu_rtdb_err_t err, const femu_rtdb_path_t *path) {
  printf("%s", femu_rtdb_err_name(err));
  if (err == FEMU_RTDB_OK) {
    char shown[FEMU_RTDB_PATH_CAP_BYTES + 2U];
    size_t n = femu_rtdb_path_format(path, shown, sizeof(shown));
    printf("\t");
    rtdb_print_hex((const uint8_t *)shown, n);
    printf("\t%zu\t%zu\t%d\t%d", femu_rtdb_path_depth(path), femu_rtdb_path_byte_len(path),
           femu_rtdb_path_is_info(path) ? 1 : 0, femu_rtdb_path_is_priority(path) ? 1 : 0);
  }
  printf("\n");
}

static femu_rtdb_json_kind_t rtdb_kind_letter(char c) {
  switch (c) {
    case 'n': return FEMU_RTDB_JSON_NULL;
    case 'b': return FEMU_RTDB_JSON_BOOL;
    case 't': return FEMU_RTDB_JSON_STRING;
    case 'a': return FEMU_RTDB_JSON_ARRAY;
    case 'o': return FEMU_RTDB_JSON_OBJECT;
    default: return FEMU_RTDB_JSON_NUMBER;
  }
}

/* `R`: the admission of the literal `hex` (any length). False when the request is malformed. */
static bool rtdb_regex_answer(const char *hex, const char *flag) {
  size_t hex_len = strlen(hex), len = 0U;
  uint8_t *pattern = (uint8_t *)malloc(hex_len / 2U + 1U);
  if (pattern == NULL) return false;
  bool ok = (strcmp(flag, "0") == 0 || strcmp(flag, "1") == 0) && decode_hex(hex, hex_len, pattern, hex_len / 2U + 1U, &len);
  if (ok) {
    printf("%s\n", rt12b_name(rt12b_admit(pattern, len, flag[0] == '1')));
  }
  free(pattern);
  return ok;
}

static int cmd_diff_rtdb(void) {
  char *line = NULL;
  size_t cap = 0U;
  static uint8_t a[16384], b[16384];
  femu_rtdb_limits_t limits = femu_rtdb_limits_production();
  femu_rtdb_script_t script;
  femu_rtdb_script_out_t script_out = {NULL, 0U, 0U, false};
  if (!femu_rtdb_script_init(&script)) return 2;
  while (getline(&line, &cap, stdin) > 0) {
    size_t len = strlen(line);
    while (len > 0U && (line[len - 1U] == '\n' || line[len - 1U] == '\r')) line[--len] = '\0';
    if (line[0] == '@') {
      script_out.len = 0U;
      femu_rtdb_script_puts(&script_out, "");
      femu_rtdb_script_line(&script, line + 1, &script_out);
      if (script_out.failed || script_out.text == NULL) return 2;
      printf("%s\n", script_out.text);
      continue;
    }
    if (line[0] == '!') {
      if (rtdb_rules_line(line + 1) != 0) return 2;
      continue;
    }
    if (line[0] == '&') {
      if (!rtdb_json_script_answer(line + 1)) return 2;
      continue;
    }
    if (line[0] == '%') {
      script_out.len = 0U;
      femu_rtdb_script_puts(&script_out, "");
      femu_rtdb_query_script_line(&script, line + 1, &script_out);
      if (script_out.failed || script_out.text == NULL) return 2;
      printf("%s\n", script_out.text);
      continue;
    }
    char *cols[64];
    size_t n = 0U;
    char *p = line;
    cols[n++] = p;
    while ((p = strchr(p, '\t')) != NULL && n < 64U) {
      *p++ = '\0';
      cols[n++] = p;
    }
    const char *op = cols[0];
    size_t al = 0U, bl = 0U;
    if (strcmp(op, "K") == 0 && n == 3U) {
      if (!rtdb_hex_arg(cols[1], a, sizeof(a), &al) || !rtdb_hex_arg(cols[2], b, sizeof(b), &bl)) return 2;
      int32_t x = 0, y = 0;
      bool xi = femu_rtdb_key_as_int(a, al, &x);
      bool yi = femu_rtdb_key_as_int(b, bl, &y);
      printf("%s\t", femu_rtdb_err_name(femu_rtdb_validate_key(a, al)));
      if (xi) printf("%" PRId32 "\t", x); else printf("-\t");
      printf("%s\t", femu_rtdb_err_name(femu_rtdb_validate_key(b, bl)));
      if (yi) printf("%" PRId32 "\t", y); else printf("-\t");
      printf("%d\t%d\n", femu_rtdb_name_compare(a, al, b, bl), femu_rtdb_utf16_cmp(a, al, b, bl));
    } else if (strcmp(op, "P") == 0 && n == 2U) {
      if (!rtdb_hex_arg(cols[1], a, sizeof(a), &al)) return 2;
      femu_rtdb_path_t path;
      rtdb_print_path_result(femu_rtdb_path_parse(a, al, &limits, &path), &path);
    } else if (strcmp(op, "J") == 0 && n == 3U) {
      if (!rtdb_hex_arg(cols[1], a, sizeof(a), &al) || !rtdb_hex_arg(cols[2], b, sizeof(b), &bl)) return 2;
      femu_rtdb_path_t base, path;
      if (femu_rtdb_path_parse(a, al, &limits, &base) != FEMU_RTDB_OK) return 2;
      rtdb_print_path_result(femu_rtdb_path_join_parse(&base, b, bl, &limits, &path), &path);
    } else if (strcmp(op, "N") == 0 && n == 3U) {
      femu_rtdb_number_t x, y;
      if (!rtdb_parse_number(cols[1], &x) || !rtdb_parse_number(cols[2], &y)) return 2;
      printf("%d\t%d\t", femu_rtdb_number_cmp(x, y), femu_rtdb_number_same_form(x, y) ? 1 : 0);
      rtdb_print_number(femu_rtdb_number_increment(x, y));
      printf("\n");
    } else if (strcmp(op, "G") == 0 && n == 5U) {
      if (!rtdb_hex_arg(cols[2], a, sizeof(a), &al) || al != FEMU_RTDB_PUSH_ID_RANDOM_LEN) return 2;
      femu_rtdb_push_id_gen_t gen;
      if (!femu_rtdb_push_id_from_state(&gen, strtoull(cols[1], NULL, 10), a, strtoull(cols[3], NULL, 10))) return 2;
      char id[FEMU_RTDB_PUSH_ID_LEN];
      femu_rtdb_push_id_current(&gen, id);
      printf("%.20s\t", id);
      const char *t = cols[4];
      bool first = true;
      while (*t != '\0') {
        char *end = NULL;
        uint64_t now = strtoull(t, &end, 10);
        if (end == t) return 2;
        femu_rtdb_push_id_next(&gen, now, id);
        printf("%s%.20s", first ? "" : ",", id);
        first = false;
        t = *end == ',' ? end + 1 : end;
      }
      printf("\n");
    } else if (strcmp(op, "S") == 0 && n == 5U) {
      femu_rtdb_sv_spec_t spec;
      memset(&spec, 0, sizeof(spec));
      const char *sv = cols[1];
      spec.kind = rtdb_kind_letter(sv[0]);
      if (sv[0] == 't') {
        if (!rtdb_hex_arg(sv + 2, a, sizeof(a), &al)) return 2;
        spec.text = a;
        spec.text_len = al;
      } else if (sv[0] == 'v') {
        if (!rtdb_parse_number(sv + 2, &spec.increment)) return 2;
      } else if (sv[0] == 'o') {
        char *end = NULL;
        spec.members = (size_t)strtoul(sv + 2, &end, 10);
        if (end == NULL || *end != ':') return 2;
        spec.has_increment = end[1] != '-';
        spec.increment_kind = rtdb_kind_letter(end[1]);
        if (end[1] == 'v' && !rtdb_parse_number(end + 3, &spec.increment)) return 2;
      }
      femu_rtdb_number_t existing;
      bool has_existing = false;
      if (strcmp(cols[3], "-") != 0 && strcmp(cols[3], "s") != 0) {
        if (!rtdb_parse_number(cols[3], &existing)) return 2;
        has_existing = true;
      }
      femu_rtdb_err_t err = FEMU_RTDB_OK;
      if (strcmp(cols[2], "-") != 0) {
        if (!rtdb_hex_arg(cols[2], b, sizeof(b), &bl)) return 2;
        if (!femu_rtdb_sv_sibling_allowed(b, bl)) err = FEMU_RTDB_ERR_INVALID_SERVER_VALUE;
      }
      femu_rtdb_sv_t parsed;
      if (err == FEMU_RTDB_OK) err = femu_rtdb_sv_parse(&spec, &parsed);
      printf("%s", femu_rtdb_err_name(err));
      if (err == FEMU_RTDB_OK) {
        printf("\t");
        rtdb_print_number(femu_rtdb_sv_resolve(&parsed, has_existing ? &existing : NULL, strtoll(cols[4], NULL, 10)));
      }
      printf("\n");
    } else if (strcmp(op, "D") == 0 && n >= 2U) {
      femu_rtdb_path_t root, paths[63];
      const femu_rtdb_path_t *sorted[63];
      femu_rtdb_path_root(&root);
      femu_rtdb_err_t err = FEMU_RTDB_OK;
      size_t count = 0U;
      for (size_t i = 1U; i < n && err == FEMU_RTDB_OK; i++) {
        if (!rtdb_hex_arg(cols[i], a, sizeof(a), &al)) return 2;
        err = femu_rtdb_path_join_parse(&root, a, al, &limits, &paths[count]);
        sorted[count] = &paths[count];
        count++;
      }
      if (err == FEMU_RTDB_OK) err = femu_rtdb_paths_check_disjoint(sorted, count);
      for (size_t i = 0U; i < count && err == FEMU_RTDB_OK; i++) {
        if (femu_rtdb_path_is_info(&paths[i])) err = FEMU_RTDB_ERR_READ_ONLY_PATH;
      }
      printf("%s\n", femu_rtdb_err_name(err));
    } else if (strcmp(op, "R") == 0 && n == 3U) {
      if (!rtdb_regex_answer(cols[1], cols[2])) return 2;
    } else {
      return 2;
    }
  }
  femu_rtdb_script_destroy(&script);
  free(script_out.text);
  free(line);
  return 0;
}
