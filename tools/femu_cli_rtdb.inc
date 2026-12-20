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

#include "femu_cli_rtdb_policy.h"
#include "femu_svc_ascii.h"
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
static void print_hex(const uint8_t *p, size_t n);

#include "femu_cli_rtdb_rules.inc"

static bool rtdb_parse_number(const char *text, femu_rtdb_number_t *out) {
  if (!text[0]) return false;
  uint32_t radix = rtdb_number_radix((uint8_t)text[0], (uint8_t)text[1]);
  if (radix == 10) {
    *out = femu_rtdb_number_int(strtoll(text + 2, NULL, 10));
    return true;
  }
  if (radix == 16) {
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

static void rtdb_print_path_result(femu_rtdb_err_t err, const femu_rtdb_path_t *path) {
  printf("%s", femu_rtdb_err_name(err));
  if (err == FEMU_RTDB_OK) {
    char shown[FEMU_RTDB_PATH_CAP_BYTES + 2U];
    size_t n = femu_rtdb_path_format(path, shown, sizeof(shown));
    printf("\t");
    print_hex((const uint8_t *)shown, n);
    printf("\t%zu\t%zu\t%d\t%d", femu_rtdb_path_depth(path), femu_rtdb_path_byte_len(path),
           femu_rtdb_path_is_info(path) ? 1 : 0, femu_rtdb_path_is_priority(path) ? 1 : 0);
  }
  printf("\n");
}

/* `R`: the admission of the literal `hex` (any length). False when the request is malformed. */
static bool rtdb_regex_answer(const char *hex, const char *flag) {
  size_t hex_len = strlen(hex), len = 0U;
  size_t capacity = rtdb_hex_capacity(hex_len);
  uint8_t *pattern = (uint8_t *)malloc(capacity);
  if (pattern == NULL) return false;
  int32_t option = rtdb_case_option((const uint8_t *)flag, strlen(flag));
  bool ok = option >= 0 && decode_hex(hex, hex_len, pattern, capacity, &len);
  if (ok) {
    printf("%s\n", rt12b_name(rt12b_admit(pattern, len, option == 1)));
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
    size_t len = rtdb_line_end((const uint8_t *)line, strlen(line));
    line[len] = '\0';
    if (line[0] == '@' || line[0] == '%') {
      script_out.len = 0U;
      femu_rtdb_script_puts(&script_out, "");
      if (line[0] == '@') femu_rtdb_script_line(&script, line + 1, &script_out);
      else femu_rtdb_query_script_line(&script, line + 1, &script_out);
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
    char *cols[64];
    size_t widths[64];
    size_t n = 0U, start = 0U;
    for (;;) {
      size_t end = n == 63U ? len : femu_svc_find((const uint8_t *)line, start, len, '\t');
      cols[n] = line + start;
      widths[n++] = end - start;
      if (end == len) break;
      line[end] = '\0';
      start = end + 1U;
    }
    uint8_t op = rtdb_oracle_operation((uint8_t)cols[0][0], widths[0], n);
    size_t al = 0U, bl = 0U;
    if (op == 'K') {
      if (!decode_hex(cols[1], widths[1], a, sizeof(a), &al) || !decode_hex(cols[2], widths[2], b, sizeof(b), &bl)) return 2;
      int32_t x = 0, y = 0;
      bool xi = femu_rtdb_key_as_int(a, al, &x);
      bool yi = femu_rtdb_key_as_int(b, bl, &y);
      printf("%s\t", femu_rtdb_err_name(femu_rtdb_validate_key(a, al)));
      if (xi) printf("%" PRId32 "\t", x); else printf("-\t");
      printf("%s\t", femu_rtdb_err_name(femu_rtdb_validate_key(b, bl)));
      if (yi) printf("%" PRId32 "\t", y); else printf("-\t");
      printf("%d\t%d\n", femu_rtdb_name_compare(a, al, b, bl), femu_rtdb_utf16_cmp(a, al, b, bl));
    } else if (op == 'P') {
      if (!decode_hex(cols[1], widths[1], a, sizeof(a), &al)) return 2;
      femu_rtdb_path_t path;
      rtdb_print_path_result(femu_rtdb_path_parse(a, al, &limits, &path), &path);
    } else if (op == 'J') {
      if (!decode_hex(cols[1], widths[1], a, sizeof(a), &al) || !decode_hex(cols[2], widths[2], b, sizeof(b), &bl)) return 2;
      femu_rtdb_path_t base, path;
      if (femu_rtdb_path_parse(a, al, &limits, &base) != FEMU_RTDB_OK) return 2;
      rtdb_print_path_result(femu_rtdb_path_join_parse(&base, b, bl, &limits, &path), &path);
    } else if (op == 'N') {
      femu_rtdb_number_t x, y;
      if (!rtdb_parse_number(cols[1], &x) || !rtdb_parse_number(cols[2], &y)) return 2;
      printf("%d\t%d\t", femu_rtdb_number_cmp(x, y), femu_rtdb_number_same_form(x, y) ? 1 : 0);
      rtdb_print_number(femu_rtdb_number_increment(x, y));
      printf("\n");
    } else if (op == 'G') {
      if (!decode_hex(cols[2], widths[2], a, sizeof(a), &al) || al != FEMU_RTDB_PUSH_ID_RANDOM_LEN) return 2;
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
    } else if (op == 'S') {
      femu_rtdb_sv_spec_t spec;
      memset(&spec, 0, sizeof(spec));
      const char *sv = cols[1];
      spec.kind = rtdb_kind_letter(sv[0]);
      if (sv[0] == 't') {
        if (!decode_hex(sv + 2, strlen(sv + 2), a, sizeof(a), &al)) return 2;
        spec.text = a;
        spec.text_len = al;
      } else if (sv[0] == 'v') {
        if (!rtdb_parse_number(sv + 2, &spec.increment)) return 2;
      } else if (sv[0] == 'o') {
        char *end = NULL;
        spec.members = (size_t)strtoul(sv + 2, &end, 10);
        if (!end || !*end) return 2;
        uint32_t form = rtdb_increment_form((uint8_t)*end, (uint8_t)end[1]);
        if (!form) return 2;
        spec.has_increment = form != 1;
        spec.increment_kind = rtdb_kind_letter((uint8_t)end[1]);
        if (form == 3 && !rtdb_parse_number(end + 3, &spec.increment)) return 2;
      }
      femu_rtdb_number_t existing;
      bool has_existing = false;
      if (strcmp(cols[3], "-") != 0 && strcmp(cols[3], "s") != 0) {
        if (!rtdb_parse_number(cols[3], &existing)) return 2;
        has_existing = true;
      }
      femu_rtdb_err_t err = FEMU_RTDB_OK;
      if (strcmp(cols[2], "-") != 0) {
        if (!decode_hex(cols[2], widths[2], b, sizeof(b), &bl)) return 2;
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
    } else if (op == 'D') {
      femu_rtdb_path_t root, paths[63];
      const femu_rtdb_path_t *sorted[63];
      femu_rtdb_path_root(&root);
      femu_rtdb_err_t err = FEMU_RTDB_OK;
      size_t count = 0U;
      for (size_t i = 1U; i < n && err == FEMU_RTDB_OK; i++) {
        if (!decode_hex(cols[i], widths[i], a, sizeof(a), &al)) return 2;
        err = femu_rtdb_path_join_parse(&root, a, al, &limits, &paths[count]);
        sorted[count] = &paths[count];
        count++;
      }
      if (err == FEMU_RTDB_OK) err = femu_rtdb_paths_check_disjoint(sorted, count);
      for (size_t i = 0U; i < count && err == FEMU_RTDB_OK; i++) {
        if (femu_rtdb_path_is_info(&paths[i])) err = FEMU_RTDB_ERR_READ_ONLY_PATH;
      }
      printf("%s\n", femu_rtdb_err_name(err));
    } else if (op == 'R') {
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
