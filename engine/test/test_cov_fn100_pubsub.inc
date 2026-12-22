/* Function-coverage suite for native/pubsub/ differential oracle drivers and PAL helpers.
 *
 * Included by test/test_tu_cov.c and registered via FEMU_TEST_SUITES_COV_FN100_PUBSUB(X).
 */

#include "femu_ps_core_rules.h"
#include "femu_ps_core_words.h"
#include "femu_ps_diff.h"
#include "femu_ps_diff_rules.h"
#include "femu_ps_event_bridge.h"
#include "femu_ps_filter.h"
#include "femu_ps_rest_rules.h"
#include "femu_ps_rest_scan.h"

#define FEMU_TEST_SUITES_COV_FN100_PUBSUB(X) \
  X(test_cov_fn100_pubsub_rules_and_helpers) \
  X(test_cov_fn100_pubsub_diff_core_and_pb) \
  X(test_cov_fn100_pubsub_diff_registry_delivery_dlt_snp)

static void fn100_ps_hex(const char *src, char *dst, size_t cap) {
  static const char kHex[] = "0123456789abcdef";
  size_t n = strlen(src);
  CHECK(n * 2U + 1U <= cap);
  for (size_t i = 0U; i < n; i++) {
    uint8_t b = (uint8_t)src[i];
    dst[i * 2U] = kHex[b >> 4U];
    dst[i * 2U + 1U] = kHex[b & 15U];
  }
  dst[n * 2U] = '\0';
}

static int fn100_ps_run_diff(const char *script, char *out, size_t out_cap) {
  FILE *in = tmpfile();
  FILE *fout = tmpfile();
  CHECK(in != NULL && fout != NULL);
  size_t len = strlen(script);
  CHECK(fwrite(script, 1U, len, in) == len);
  rewind(in);
  int status = femu_ps_diff_main(in, fout);
  rewind(fout);
  size_t got = fread(out, 1U, out_cap - 1U, fout);
  out[got] = '\0';
  fclose(in);
  fclose(fout);
  return status;
}

static size_t fn100_ps_copy_line_field(const char *text, size_t line_idx, size_t field_idx,
                                       char *dst, size_t cap) {
  const char *p = text;
  for (size_t i = 0U; i < line_idx; i++) {
    p = strchr(p, '\n');
    if (p == NULL) return 0U;
    p++;
  }
  for (size_t j = 0U; j < field_idx; j++) {
    const char *tab = strchr(p, '\t');
    const char *nl = strchr(p, '\n');
    if (tab == NULL || (nl != NULL && tab > nl)) return 0U;
    p = tab + 1;
  }
  size_t n = 0U;
  while (p[n] != '\0' && p[n] != '\t' && p[n] != '\n' && n + 1U < cap) {
    dst[n] = p[n];
    n++;
  }
  dst[n] = '\0';
  return n;
}

static void fn100_ps_append(char *buf, size_t cap, size_t *pos, const char *fmt, ...) {
  CHECK(*pos < cap);
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf + *pos, cap - *pos, fmt, ap);
  va_end(ap);
  CHECK(n >= 0 && (size_t)n < cap - *pos);
  *pos += (size_t)n;
}

static void fn100_ps_first_ack_id(const char *received, char *dst, size_t cap) {
  size_t n = 0U;
  while (received[n] != '\0' && received[n] != ':' && received[n] != '|' && received[n] != ';' && n + 1U < cap) {
    dst[n] = received[n];
    n++;
  }
  dst[n] = '\0';
}

static FEMU_TEST_NOINLINE void test_cov_fn100_pubsub_rules_and_helpers(void) {
  /* femu_ps_core_rules.h */
  CHECK(femu_ps_hex_digit('0') == 0U);
  CHECK(femu_ps_hex_digit('9') == 9U);
  CHECK(femu_ps_hex_digit('a') == 10U);
  CHECK(femu_ps_hex_digit('f') == 15U);
  CHECK(femu_ps_hex_digit('A') == 16U);
  CHECK(femu_ps_hex_digit('z') == 16U);
  CHECK(femu_ps_list_mark(0U, 0U, ',') == '-');
  CHECK(femu_ps_list_mark(0U, 2U, ',') == 0U);
  CHECK(femu_ps_list_mark(1U, 2U, ';') == ';');

  /* femu_ps_core_words.h */
  CHECK(femu_ps_dlt_command((const uint8_t *)"CLEAR", 5U, 2U) == 1U);
  CHECK(femu_ps_dlt_command((const uint8_t *)"IAM", 3U, 3U) == 2U);
  CHECK(femu_ps_dlt_command((const uint8_t *)"GRANTS", 6U, 3U) == 3U);
  CHECK(femu_ps_dlt_command((const uint8_t *)"NUM", 3U, 3U) == 4U);
  CHECK(femu_ps_dlt_command((const uint8_t *)"AUTH", 4U, 4U) == 5U);
  CHECK(femu_ps_dlt_command((const uint8_t *)"PULL", 4U, 7U) == 6U);
  CHECK(femu_ps_dlt_command((const uint8_t *)"PEND", 4U, 2U) == 7U);
  CHECK(femu_ps_dlt_command((const uint8_t *)"RETRY", 5U, 3U) == 8U);
  CHECK(femu_ps_dlt_command((const uint8_t *)"HELD", 4U, 4U) == 9U);
  CHECK(femu_ps_dlt_command((const uint8_t *)"RES", 3U, 5U) == 10U);
  CHECK(femu_ps_dlt_command((const uint8_t *)"NOPE", 4U, 2U) == 0U);

  CHECK(femu_ps_snp_command((const uint8_t *)"STATE", 5U, 3U) == 1U);
  CHECK(femu_ps_snp_command((const uint8_t *)"C", 1U, 6U) == 2U);
  CHECK(femu_ps_snp_command((const uint8_t *)"G", 1U, 4U) == 3U);
  CHECK(femu_ps_snp_command((const uint8_t *)"U", 1U, 5U) == 4U);
  CHECK(femu_ps_snp_command((const uint8_t *)"D", 1U, 4U) == 5U);
  CHECK(femu_ps_snp_command((const uint8_t *)"L", 1U, 4U) == 6U);
  CHECK(femu_ps_snp_command((const uint8_t *)"T", 1U, 6U) == 7U);
  CHECK(femu_ps_snp_command((const uint8_t *)"S", 1U, 6U) == 8U);
  CHECK(femu_ps_snp_command((const uint8_t *)"BIG", 3U, 6U) == 9U);
  CHECK(femu_ps_snp_command((const uint8_t *)"Z", 1U, 3U) == 0U);

  /* femu_ps_diff_rules.h */
  CHECK(femu_ps_diff_hex('5', false) == 5U);
  CHECK(femu_ps_diff_hex('c', false) == 12U);
  CHECK(femu_ps_diff_hex('C', false) == 16U);
  CHECK(femu_ps_diff_hex('C', true) == 12U);
  CHECK(femu_ps_diff_hex('?', true) == 16U);
  uint8_t dec[4];
  CHECK(femu_ps_diff_unhex((const uint8_t *)"0aFF", 4U, true, dec));
  CHECK(dec[0] == 0x0aU && dec[1] == 0xffU);
  CHECK(!femu_ps_diff_unhex((const uint8_t *)"0aF", 3U, true, dec));
  CHECK(!femu_ps_diff_unhex((const uint8_t *)"0aZZ", 4U, true, dec));
  CHECK(femu_ps_diff_field_room(2U, 3U));
  CHECK(!femu_ps_diff_field_room(3U, 3U));
  CHECK(femu_ps_diff_route(true, 4U, 4U));
  CHECK(!femu_ps_diff_route(true, 3U, 4U));
  CHECK(femu_ps_diff_seconds_nanos(2LL) == 2000000000LL);
  CHECK(femu_ps_diff_seconds_nanos(9223372037LL) == INT64_MAX);
  CHECK(femu_ps_diff_seconds_nanos(-9223372037LL) == INT64_MIN);
  CHECK(femu_ps_diff_below(17ULL, 5U) == 2U);
  CHECK(femu_ps_diff_gen_plan(true, 0U, 1U) == 0U);
  CHECK(femu_ps_diff_gen_plan(false, 2U, 3U) == 1U);
  CHECK(femu_ps_diff_gen_plan(false, 2U, 2U) == 2U);
  CHECK(femu_ps_diff_gen_plan(true, 2U, 1U) == 3U);
  CHECK(femu_ps_diff_gen_plan(false, 2U, 1U) == 4U);
  CHECK(femu_ps_diff_class_bits(true, false, true, true) == 13U);
  CHECK(femu_ps_diff_pending(false, 9U) == 0U);
  CHECK(femu_ps_diff_pending(true, 9U) == 9U);
  CHECK(femu_ps_diff_expiration_form(false, false) == 0U);
  CHECK(femu_ps_diff_expiration_form(true, false) == 1U);
  CHECK(femu_ps_diff_expiration_form(true, true) == 2U);
  CHECK(!femu_ps_diff_separated(0U));
  CHECK(femu_ps_diff_separated(1U));
  CHECK(femu_ps_diff_find((const uint8_t *)"a=b", 3U, '=') == 1U);
  CHECK(femu_ps_diff_find((const uint8_t *)"abc", 3U, '=') == 3U);

  /* femu_ps_event_bridge.h */
  CHECK(femu_ps_stage_events(true, true, true));
  CHECK(!femu_ps_stage_events(true, false, true));

  /* femu_ps_filter.c */
  CHECK(femu_ps_filter_is_space(' '));
  CHECK(femu_ps_filter_is_space('\t'));
  CHECK(femu_ps_filter_is_space('\n'));
  CHECK(femu_ps_filter_is_space('\r'));
  CHECK(!femu_ps_filter_is_space('a'));

  /* femu_ps_rest_rules.h */
  CHECK(femu_ps_digits_end((const uint8_t *)"123a", 4U, 0U) == 3U);
  CHECK(femu_ps_digits_end((const uint8_t *)"456", 3U, 0U) == 3U);
  CHECK(femu_ps_duration_overflow(38U) == 1U);
  CHECK(femu_ps_duration_overflow(39U) == 2U);
  CHECK(femu_ps_policy_version_fits(0LL));
  CHECK(femu_ps_policy_version_fits(4294967295LL));
  CHECK(!femu_ps_policy_version_fits(-1LL));
  CHECK(!femu_ps_policy_version_fits(4294967296LL));
  CHECK(femu_ps_filter_position_fits(1U, 20U));
  CHECK(!femu_ps_filter_position_fits(0U, 1U));
  CHECK(!femu_ps_filter_position_fits(1U, 21U));
  CHECK(femu_ps_bad_escape((const uint8_t *)"a=%2f%AZ", 8U));
  CHECK(!femu_ps_bad_escape((const uint8_t *)"a=%2f%a9", 8U));
  CHECK(femu_ps_bad_escape((const uint8_t *)"a=%2", 4U));
  CHECK(femu_ps_bad_escape((const uint8_t *)"a=%zz", 5U));

  /* femu_ps_rest_scan.h */
  uint64_t next = 0U;
  CHECK(femu_ps_decimal_step(12ULL, 3U, 1000ULL, &next) && next == 123ULL);
  CHECK(!femu_ps_decimal_step(100ULL, 1U, 1000ULL, &next) && next == 100ULL);
}

static FEMU_TEST_NOINLINE void test_cov_fn100_pubsub_diff_core_and_pb(void) {
  char h_proj[128], h_bad_proj[128], h_tid[128], h_topic[256], h_sub[256];
  char h_flt[256], h_k[64], h_v[64], h_ord[64], h_dbg[128];
  fn100_ps_hex("demo-proj", h_proj, sizeof(h_proj));
  fn100_ps_hex("X!", h_bad_proj, sizeof(h_bad_proj));
  fn100_ps_hex("topic-1", h_tid, sizeof(h_tid));
  fn100_ps_hex("projects/demo-proj/topics/topic-1", h_topic, sizeof(h_topic));
  fn100_ps_hex("projects/demo-proj/subscriptions/sub-1", h_sub, sizeof(h_sub));
  fn100_ps_hex("attributes.env = \"prod\"", h_flt, sizeof(h_flt));
  fn100_ps_hex("env", h_k, sizeof(h_k));
  fn100_ps_hex("prod", h_v, sizeof(h_v));
  fn100_ps_hex("ord-1", h_ord, sizeof(h_ord));
  fn100_ps_hex("hi\n\t", h_dbg, sizeof(h_dbg));

  char script[8192];
  size_t pos = 0U;
  fn100_ps_append(script, sizeof(script), &pos, "PROJ\t%s\n", h_proj);
  fn100_ps_append(script, sizeof(script), &pos, "PROJ\t%s\n", h_bad_proj);
  fn100_ps_append(script, sizeof(script), &pos, "RID\ttopic\t%s\n", h_tid);
  fn100_ps_append(script, sizeof(script), &pos, "TPARSE\t%s\n", h_topic);
  fn100_ps_append(script, sizeof(script), &pos, "SPARSE\t%s\n", h_sub);
  fn100_ps_append(script, sizeof(script), &pos, "TNEW\t%s\t%s\n", h_proj, h_tid);
  fn100_ps_append(script, sizeof(script), &pos, "SNEW\t%s\t%s\n", h_proj, h_tid);
  fn100_ps_append(script, sizeof(script), &pos, "TNEW\t%s\t%s\n", h_bad_proj, h_tid);
  fn100_ps_append(script, sizeof(script), &pos, "FILTER\t%s\t%s=%s\n", h_flt, h_k, h_v);
  fn100_ps_append(script, sizeof(script), &pos, "FILTER\t%s\t-\n", h_flt);
  fn100_ps_append(script, sizeof(script), &pos, "FILTER\t28\t-\n");
  fn100_ps_append(script, sizeof(script), &pos, "MSG\t*16\t%s=%s\t%s\n", h_k, h_v, h_ord);
  fn100_ps_append(script, sizeof(script), &pos, "LABEL\t%s\t%s\n", h_k, h_v);
  fn100_ps_append(script, sizeof(script), &pos, "CLASS\t0041\t007a\n");
  fn100_ps_append(script, sizeof(script), &pos, "DBG\t%s\n", h_dbg);
  /* PBGEN across message types that cover scalar, bytes, repeated, map, enum, double, and nested messages. */
  const char *pb_types[] = {
      "google.pubsub.v1.Topic",
      "google.pubsub.v1.Subscription",
      "google.pubsub.v1.PubsubMessage",
      "google.pubsub.v1.PublishRequest",
      "google.protobuf.Struct",
      "google.protobuf.Value",
  };
  for (size_t i = 0U; i < sizeof(pb_types) / sizeof(pb_types[0]); i++) {
    for (unsigned seed = 1U; seed <= 8U; seed++) {
      fn100_ps_append(script, sizeof(script), &pos, "PBGEN\t%s\t%u\t%u\n",
                      pb_types[i], seed, (seed & 1U));
    }
  }
  fn100_ps_append(script, sizeof(script), &pos, "PBDEC\tgoogle.pubsub.v1.Topic\tff\n");

  char *out = (char *)malloc(262144U);
  CHECK(out != NULL);
  int status = fn100_ps_run_diff(script, out, 262144U);
  CHECK(status == 0);
  CHECK(strstr(out, "OK\n") != NULL);
  CHECK(strstr(out, "ERR\t") != NULL);

  /* Extract one generated Topic protobuf hex (line 15) and round-trip it via PBDEC. */
  char pb_hex[65536];
  size_t pb_len = fn100_ps_copy_line_field(out, 15U, 1U, pb_hex, sizeof(pb_hex));
  CHECK(pb_len > 0U || out[0] != '\0');
  char dec_script[65700];
  (void)snprintf(dec_script, sizeof(dec_script),
                 "PBDEC\tgoogle.pubsub.v1.Topic\t%s\n"
                 "UNKNOWN\n",
                 pb_hex);
  char dec_out[65700];
  CHECK(fn100_ps_run_diff(dec_script, dec_out, sizeof(dec_out)) == 1);
  CHECK(strncmp(dec_out, "OK\t", 3U) == 0);
  CHECK(strstr(dec_out, "BAD\n") != NULL);
  free(out);
}

static FEMU_TEST_NOINLINE void test_cov_fn100_pubsub_diff_registry_delivery_dlt_snp(void) {
  char h_proj[128], h_topic[256], h_dlt[256], h_sub[256], h_sub2[256], h_sub3[256];
  char h_snap[256], h_snap2[256], h_data[64], h_k[64], h_v[64], h_ord[64], h_mid[64];
  char h_role1[128], h_role2[128], h_mem1[128], h_mem2[128], h_etag[64], h_num[64];
  char h_ep[128], h_flt[128];

  fn100_ps_hex("demo-proj", h_proj, sizeof(h_proj));
  fn100_ps_hex("projects/demo-proj/topics/top1", h_topic, sizeof(h_topic));
  fn100_ps_hex("projects/demo-proj/topics/dlt1", h_dlt, sizeof(h_dlt));
  fn100_ps_hex("projects/demo-proj/subscriptions/sub1", h_sub, sizeof(h_sub));
  fn100_ps_hex("projects/demo-proj/subscriptions/sub2", h_sub2, sizeof(h_sub2));
  fn100_ps_hex("projects/demo-proj/subscriptions/sub3", h_sub3, sizeof(h_sub3));
  fn100_ps_hex("projects/demo-proj/snapshots/snap1", h_snap, sizeof(h_snap));
  fn100_ps_hex("projects/demo-proj/snapshots/snap2", h_snap2, sizeof(h_snap2));
  fn100_ps_hex("hello", h_data, sizeof(h_data));
  fn100_ps_hex("k1", h_k, sizeof(h_k));
  fn100_ps_hex("v1", h_v, sizeof(h_v));
  fn100_ps_hex("ord", h_ord, sizeof(h_ord));
  fn100_ps_hex("m-custom-1", h_mid, sizeof(h_mid));
  fn100_ps_hex("roles/pubsub.publisher", h_role1, sizeof(h_role1));
  fn100_ps_hex("roles/pubsub.subscriber", h_role2, sizeof(h_role2));
  fn100_ps_hex("serviceAccount:a@example.com", h_mem1, sizeof(h_mem1));
  fn100_ps_hex("serviceAccount:b@example.com", h_mem2, sizeof(h_mem2));
  fn100_ps_hex("etag-1", h_etag, sizeof(h_etag));
  fn100_ps_hex("123456789", h_num, sizeof(h_num));
  fn100_ps_hex("https://example.com/push", h_ep, sizeof(h_ep));
  fn100_ps_hex("", h_flt, sizeof(h_flt));

  char *script = (char *)malloc(32768U);
  char *out = (char *)malloc(65536U);
  CHECK(script != NULL && out != NULL);
  size_t pos = 0U;

  /* Step 1: Registry + Policy + List + Snapshot + Delivery + Dead-letter setup */
  fn100_ps_append(script, 32768U, &pos, "REG\tNEW\n");
  fn100_ps_append(script, 32768U, &pos, "REG\tT+\t%s\n", h_topic);
  fn100_ps_append(script, 32768U, &pos, "REG\tT+\t%s\n", h_dlt);
  fn100_ps_append(script, 32768U, &pos, "REG\tT+\t%s\n", h_topic); /* duplicate -> ERR */
  fn100_ps_append(script, 32768U, &pos, "REG\tTX\t%s\n", h_topic);
  /* s1: retention with nanos, dead-letter (max 5), retry, expiration TTL */
  fn100_ps_append(script, 32768U, &pos,
                  "REG\tS+\t%s\t%s\t10,1,600.500000000,0,%s,%s:5,10.100000000:60,,86400\n",
                  h_sub, h_topic, h_flt, h_dlt);
  /* s2: no retention, no dead-letter, no retry, expiration = 'n' */
  fn100_ps_append(script, 32768U, &pos,
                  "REG\tS+\t%s\t%s\t10,0,-,0,,-,-,%s,n\n",
                  h_sub2, h_topic, h_ep);
  /* s3: expiration = '-' */
  fn100_ps_append(script, 32768U, &pos,
                  "REG\tS+\t%s\t%s\t10,0,-,0,,-,-,,-\n",
                  h_sub3, h_topic);
  fn100_ps_append(script, 32768U, &pos, "REG\tSG\t%s\n", h_sub);
  fn100_ps_append(script, 32768U, &pos, "REG\tSG\t%s\n", h_sub2);
  fn100_ps_append(script, 32768U, &pos, "REG\tSG\t%s\n", h_sub3);
  fn100_ps_append(script, 32768U, &pos, "REG\tSU\t%s\t0\t15,_,_,_,_,_,_,_,_\n", h_sub);
  fn100_ps_append(script, 32768U, &pos, "REG\tN+\t%s\t%s\t1000\n", h_snap, h_sub);
  fn100_ps_append(script, 32768U, &pos, "REG\tNG\t%s\t1000\n", h_snap);
  fn100_ps_append(script, 32768U, &pos, "REG\tPS\t%s\t%s\t1\t%s=%s+%s;%s=%s\n",
                  h_topic, h_etag, h_role1, h_mem1, h_mem2, h_role2, h_mem1);
  fn100_ps_append(script, 32768U, &pos, "REG\tPG\t%s\n", h_topic);
  fn100_ps_append(script, 32768U, &pos, "REG\tPG\t%s\n", h_snap2); /* missing -> ERR */
  fn100_ps_append(script, 32768U, &pos, "REG\tL\tT\t%s\t1000\t10\t\t0\t637478\n", h_proj);
  fn100_ps_append(script, 32768U, &pos, "REG\tL\tS\t%s\t1000\t10\t\t0\t637478\n", h_proj);
  fn100_ps_append(script, 32768U, &pos, "REG\tL\tTS\t%s\t1000\t10\t\t0\t637478\n", h_topic);
  fn100_ps_append(script, 32768U, &pos, "REG\tL\tN\t%s\t1000\t10\t\t0\t637478\n", h_proj);
  fn100_ps_append(script, 32768U, &pos, "REG\tL\tTN\t%s\t1000\t10\t\t0\t637478\n", h_topic);
  fn100_ps_append(script, 32768U, &pos, "REG\tTOK\t%s\n", h_topic);
  fn100_ps_append(script, 32768U, &pos, "REG\tN-\t%s\t1000\n", h_snap);

  /* Delivery + Snapshot setup */
  fn100_ps_append(script, 32768U, &pos, "DLV\tSEED\t42\n");
  fn100_ps_append(script, 32768U, &pos, "DLV\tPUSHMIN\t1000\n");
  fn100_ps_append(script, 32768U, &pos, "DLV\tFN\t%s\n", h_sub3);
  fn100_ps_append(script, 32768U, &pos, "DLV\tPUB\t%s\t1000000000\t%s|%s=%s|%s;%s|-|\t-\n",
                  h_topic, h_data, h_k, h_v, h_ord, h_data);
  fn100_ps_append(script, 32768U, &pos, "DLV\tPUB\t%s\t1000000000\t%s|-|\t%s\n",
                  h_topic, h_data, h_mid);
  fn100_ps_append(script, 32768U, &pos, "DLV\tPUB\t%s\t1000000000\t-\t-\n", h_topic);
  fn100_ps_append(script, 32768U, &pos, "DLV\tPUBN\t%s\t1000000000\t2\t%s\n", h_topic, h_data);
  fn100_ps_append(script, 32768U, &pos, "SNP\tBIG\t%s\t2000000000\t2\t16\n", h_topic);
  fn100_ps_append(script, 32768U, &pos, "SNP\tC\t%s\t%s\t%s=%s\t2000000000\n",
                  h_snap2, h_sub, h_k, h_v);
  fn100_ps_append(script, 32768U, &pos, "SNP\tG\t%s\t2000000000\n", h_snap2);
  fn100_ps_append(script, 32768U, &pos, "SNP\tG\t%s\t2000000000\n", h_snap); /* deleted -> ERR */
  fn100_ps_append(script, 32768U, &pos, "SNP\tU\t%s\t%s=%s\t2000000000\n",
                  h_snap2, h_k, h_v);
  fn100_ps_append(script, 32768U, &pos, "SNP\tL\t%s\t2000000000\n", h_proj);
  fn100_ps_append(script, 32768U, &pos, "SNP\tSTATE\t%s\n", h_proj);

  /* Pull on s1 so we can inspect ack IDs in line 38. */
  fn100_ps_append(script, 32768U, &pos, "DLV\tPULL\t%s\t10\t2000000000\t2000000000\t0\n", h_sub);
  fn100_ps_append(script, 32768U, &pos, "DLV\tPULL\t%s\t10\t2000000000\t2000000000\t1\n", h_sub);
  fn100_ps_append(script, 32768U, &pos, "DLV\tNEXT\t%s\t2000000000\t2000000000\n", h_sub);
  fn100_ps_append(script, 32768U, &pos, "DLV\tPULL\t%s\t10\t2000000000\t2000000000\t0\n", h_snap); /* ERR */
  fn100_ps_append(script, 32768U, &pos, "DLV\tEXP\t%s\t30000000000\t30000000000\n", h_sub);
  fn100_ps_append(script, 32768U, &pos, "DLV\tEXPALL\t30000000000\t30000000000\n");
  fn100_ps_append(script, 32768U, &pos, "DLV\tCONV\t%s\t30000000000\t30000000000\n", h_sub);
  fn100_ps_append(script, 32768U, &pos, "DLV\tDONE\t%s\t%s\n", h_sub, h_mid);
  fn100_ps_append(script, 32768U, &pos, "SNP\tT\t%s\t1000000000\t40000000000\t40000000000\n", h_sub);
  fn100_ps_append(script, 32768U, &pos, "SNP\tS\t%s\t%s\t40000000000\t40000000000\n", h_sub, h_snap2);
  fn100_ps_append(script, 32768U, &pos, "SNP\tD\t%s\t40000000000\n", h_snap2);

  /* Dead-letter commands: enable IAM & grants, set project numbers, exhaust 5 attempts to reserve transfers. */
  fn100_ps_append(script, 32768U, &pos, "DLT\tIAM\t1\n");
  fn100_ps_append(script, 32768U, &pos, "DLT\tGRANTS\t1\n");
  fn100_ps_append(script, 32768U, &pos, "DLT\tNUM\t%s=%s\n", h_proj, h_num);
  fn100_ps_append(script, 32768U, &pos, "DLT\tAUTH\t%s\t%s\n", h_sub, h_dlt);
  /* Pull/expire repeatedly (times spaced far past retry max backoff 60s). */
  int64_t t_ns = 50000000000LL;
  for (int attempt = 0; attempt < 7; attempt++) {
    fn100_ps_append(script, 32768U, &pos, "DLT\tPULL\t%s\t10\t%lld\t%lld\t0\n",
                    h_sub, (long long)t_ns, (long long)t_ns);
    t_ns += 120000000000LL;
  }
  fn100_ps_append(script, 32768U, &pos, "DLT\tPEND\n");
  fn100_ps_append(script, 32768U, &pos, "DLT\tRETRY\t%lld\n", (long long)t_ns);
  fn100_ps_append(script, 32768U, &pos, "DLT\tNUM\t-\n");
  fn100_ps_append(script, 32768U, &pos, "DLT\tPULL\t%s\t10\t%lld\t%lld\t0\n",
                  h_snap, (long long)t_ns, (long long)t_ns); /* missing sub -> ERR */
  fn100_ps_append(script, 32768U, &pos, "DLT\tCLEAR\n");
  fn100_ps_append(script, 32768U, &pos, "REG\tS-\t%s\n", h_sub);
  fn100_ps_append(script, 32768U, &pos, "REG\tCP\t%s\n", h_proj);
  fn100_ps_append(script, 32768U, &pos, "REG\tT-\t%s\n", h_dlt);

  /* Note: run a second focused script for DLV KEEP/MOD/MODS/ACK and DLT HELD/RES with exact dynamic IDs. */
  CHECK(fn100_ps_run_diff(script, out, 65536U) == 0);
  CHECK(strstr(out, "OK\n") != NULL);
  CHECK(strstr(out, "ERR\t") != NULL);

  /* Focused script 2: extract real ack ID and run DLV KEEP/MOD/MODS/ACK in the same registry lifetime. */
  FILE *fout = tmpfile();
  CHECK(fout != NULL);
  char l_new[2][64] = {"REG", "NEW"};
  char *f_new[] = {l_new[0], l_new[1]};
  CHECK(femu_ps_registry_diff_handle(fout, f_new, 2U));

  char l_t1[3][256] = {"REG", "T+"};
  (void)snprintf(l_t1[2], sizeof(l_t1[2]), "%s", h_topic);
  char *f_t1[] = {l_t1[0], l_t1[1], l_t1[2]};
  CHECK(femu_ps_registry_diff_handle(fout, f_t1, 3U));

  char l_td[3][256] = {"REG", "T+"};
  (void)snprintf(l_td[2], sizeof(l_td[2]), "%s", h_dlt);
  char *f_td[] = {l_td[0], l_td[1], l_td[2]};
  CHECK(femu_ps_registry_diff_handle(fout, f_td, 3U));

  char l_s[5][512] = {"REG", "S+"};
  (void)snprintf(l_s[2], sizeof(l_s[2]), "%s", h_sub);
  (void)snprintf(l_s[3], sizeof(l_s[3]), "%s", h_topic);
  (void)snprintf(l_s[4], sizeof(l_s[4]), "10,0,-,0,,%s:5,-,,-", h_dlt);
  char *f_s[] = {l_s[0], l_s[1], l_s[2], l_s[3], l_s[4]};
  CHECK(femu_ps_registry_diff_handle(fout, f_s, 5U));

  char h_mid2[64];
  fn100_ps_hex("m-custom-2", h_mid2, sizeof(h_mid2));
  char l_pub[6][512] = {"DLV", "PUB"};
  (void)snprintf(l_pub[2], sizeof(l_pub[2]), "%s", h_topic);
  (void)snprintf(l_pub[3], sizeof(l_pub[3]), "1000000000");
  (void)snprintf(l_pub[4], sizeof(l_pub[4]), "%s|%s=%s|;%s|-|", h_data, h_k, h_v, h_data);
  (void)snprintf(l_pub[5], sizeof(l_pub[5]), "%s,%s", h_mid, h_mid2);
  char *f_pub[] = {l_pub[0], l_pub[1], l_pub[2], l_pub[3], l_pub[4], l_pub[5]};
  CHECK(femu_ps_delivery_diff_handle(fout, f_pub, 6U));

  /* Capture ack ID from DLV PULL output. */
  FILE *pull_out = tmpfile();
  CHECK(pull_out != NULL);
  char l_dp[7][256] = {"DLV", "PULL"};
  (void)snprintf(l_dp[2], sizeof(l_dp[2]), "%s", h_sub);
  (void)snprintf(l_dp[3], sizeof(l_dp[3]), "1");
  (void)snprintf(l_dp[4], sizeof(l_dp[4]), "2000000000");
  (void)snprintf(l_dp[5], sizeof(l_dp[5]), "2000000000");
  (void)snprintf(l_dp[6], sizeof(l_dp[6]), "0");
  char *f_dp[] = {l_dp[0], l_dp[1], l_dp[2], l_dp[3], l_dp[4], l_dp[5], l_dp[6]};
  CHECK(femu_ps_delivery_diff_handle(pull_out, f_dp, 7U));
  rewind(pull_out);
  char pull_buf[2048];
  size_t pull_got = fread(pull_buf, 1U, sizeof(pull_buf) - 1U, pull_out);
  pull_buf[pull_got] = '\0';
  fclose(pull_out);
  char received[2048], ack_id[1024];
  CHECK(fn100_ps_copy_line_field(pull_buf, 0U, 1U, received, sizeof(received)) > 0U);
  fn100_ps_first_ack_id(received, ack_id, sizeof(ack_id));
  CHECK(ack_id[0] != '\0' && ack_id[0] != '-');

  char l_keep[6][1024] = {"DLV", "KEEP"};
  (void)snprintf(l_keep[2], sizeof(l_keep[2]), "%s", h_sub);
  (void)snprintf(l_keep[3], sizeof(l_keep[3]), "%s", ack_id);
  (void)snprintf(l_keep[4], sizeof(l_keep[4]), "2000000000");
  (void)snprintf(l_keep[5], sizeof(l_keep[5]), "2000000000");
  char *f_keep[] = {l_keep[0], l_keep[1], l_keep[2], l_keep[3], l_keep[4], l_keep[5]};
  CHECK(femu_ps_delivery_diff_handle(fout, f_keep, 6U));

  char l_mod[7][1024] = {"DLV", "MOD"};
  (void)snprintf(l_mod[2], sizeof(l_mod[2]), "%s", h_sub);
  (void)snprintf(l_mod[3], sizeof(l_mod[3]), "%s", ack_id);
  (void)snprintf(l_mod[4], sizeof(l_mod[4]), "30");
  (void)snprintf(l_mod[5], sizeof(l_mod[5]), "2000000000");
  (void)snprintf(l_mod[6], sizeof(l_mod[6]), "2000000000");
  char *f_mod[] = {l_mod[0], l_mod[1], l_mod[2], l_mod[3], l_mod[4], l_mod[5], l_mod[6]};
  CHECK(femu_ps_delivery_diff_handle(fout, f_mod, 7U));

  char l_mods[6][1027] = {"DLV", "MODS"};
  (void)snprintf(l_mods[2], sizeof(l_mods[2]), "%s", h_sub);
  (void)snprintf(l_mods[3], sizeof(l_mods[3]), "%s=45", ack_id);
  (void)snprintf(l_mods[4], sizeof(l_mods[4]), "2000000000");
  (void)snprintf(l_mods[5], sizeof(l_mods[5]), "2000000000");
  char *f_mods[] = {l_mods[0], l_mods[1], l_mods[2], l_mods[3], l_mods[4], l_mods[5]};
  CHECK(femu_ps_delivery_diff_handle(fout, f_mods, 6U));

  char l_ack[4][1024] = {"DLV", "ACK"};
  (void)snprintf(l_ack[2], sizeof(l_ack[2]), "%s", h_sub);
  (void)snprintf(l_ack[3], sizeof(l_ack[3]), "%s", ack_id);
  char *f_ack[] = {l_ack[0], l_ack[1], l_ack[2], l_ack[3]};
  CHECK(femu_ps_delivery_diff_handle(fout, f_ack, 4U));

  /* Enable IAM without grants so DLT PULL reserves dead-letter transfers and leaves them pending. */
  char l_iam[3][16] = {"DLT", "IAM", "1"};
  char *f_iam[] = {l_iam[0], l_iam[1], l_iam[2]};
  CHECK(femu_ps_dead_letter_diff_handle(fout, f_iam, 3U));

  char l_clr[2][16] = {"DLT", "CLEAR"};
  char *f_clr[] = {l_clr[0], l_clr[1]};
  CHECK(femu_ps_dead_letter_diff_handle(fout, f_clr, 2U));

  char l_gr[3][16] = {"DLT", "GRANTS", "0"};
  char *f_gr[] = {l_gr[0], l_gr[1], l_gr[2]};
  CHECK(femu_ps_dead_letter_diff_handle(fout, f_gr, 3U));

  t_ns = 2000000000LL;
  for (int i = 0; i < 8; i++) {
    char l_p[7][256] = {"DLT", "PULL"};
    (void)snprintf(l_p[2], sizeof(l_p[2]), "%s", h_sub);
    (void)snprintf(l_p[3], sizeof(l_p[3]), "10");
    (void)snprintf(l_p[4], sizeof(l_p[4]), "%lld", (long long)t_ns);
    (void)snprintf(l_p[5], sizeof(l_p[5]), "%lld", (long long)t_ns);
    (void)snprintf(l_p[6], sizeof(l_p[6]), "0");
    char *f_p[] = {l_p[0], l_p[1], l_p[2], l_p[3], l_p[4], l_p[5], l_p[6]};
    CHECK(femu_ps_dead_letter_diff_handle(fout, f_p, 7U));
    t_ns += 20000000000LL;
  }

  /* Query pending transfers and attempt HELD/RES on held index 0. */
  char l_pend[2][16] = {"DLT", "PEND"};
  char *f_pend[] = {l_pend[0], l_pend[1]};
  CHECK(femu_ps_dead_letter_diff_handle(fout, f_pend, 2U));

  char l_res[5][64] = {"DLT", "RES", "0", "200000000000", "200000000000"};
  char *f_res[] = {l_res[0], l_res[1], l_res[2], l_res[3], l_res[4]};
  CHECK(femu_ps_dead_letter_diff_handle(fout, f_res, 5U));

  char l_held[4][64] = {"DLT", "HELD", "0", "200000000000"};
  char *f_held[] = {l_held[0], l_held[1], l_held[2], l_held[3]};
  CHECK(femu_ps_dead_letter_diff_handle(fout, f_held, 4U));

  /* Also verify non-matching commands return false cleanly. */
  char l_bad[2][16] = {"NOOP", "X"};
  char *f_bad[] = {l_bad[0], l_bad[1]};
  CHECK(!femu_ps_pb_diff_handle(fout, f_bad, 2U));
  CHECK(!femu_ps_snapshot_diff_handle(fout, f_bad, 2U));

  femu_ps_dead_letter_diff_end();
  femu_ps_registry_diff_end();
  CHECK(femu_ps_registry_diff_registry() == NULL);
  fclose(fout);
  free(script);
  free(out);
}
