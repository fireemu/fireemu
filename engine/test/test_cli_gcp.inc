#include "../tools/femu_cli_gcp_rules.h"
#include "../tools/femu_cli_init_rules.h"

static void test_cli_gcp(void) {
  assert(femu_init_absolute('/', 0, 0));
  assert(femu_init_absolute('C', ':', '\\'));
  assert(femu_init_absolute('z', ':', '/'));
  assert(femu_init_absolute('\\', '\\', 's'));
  assert(!femu_init_absolute('C', ':', 'x'));
  assert(!femu_init_absolute('1', ':', '/'));
  assert(!femu_init_absolute('a', '\\', 'b'));
  /* Bundle section matching must include bytes after an embedded NUL. */
  static const uint8_t section[] = "pubsubTopics\0NEVER_COPY_THIS_VALUE";
  femu_slice_t topic = femu_slice_from_cstr("pubsubTopics");
  assert(femu_slice_eq(femu_slice_from_bytes(section, topic.len), topic));
  assert(!femu_slice_eq(femu_slice_from_bytes(section, sizeof section - 1), topic));
  for (unsigned c = 0; c <= 255; ++c) {
    assert(femu_gcp_safe_byte(0, 0, c) == (c >= 32 && c != 127));
    assert(femu_gcp_safe_byte(0, 194, c) == (c >= 32 && c != 127 && (c < 128 || c > 159)));
    assert(femu_gcp_safe_byte(226, 128, c) == (c >= 32 && c != 127 && c != 142 && c != 143 && (c < 170 || c > 174)));
    assert(femu_gcp_safe_byte(226, 129, c) == (c >= 32 && c != 127 && (c < 166 || c > 169)));
    uint8_t alm[] = {0xd8, (uint8_t)c};
    assert(femu_gcp_safe_text(alm, 2) == (c >= 32 && c != 127 && c != 0x9c));
    uint8_t seq[] = {'a', 226, 128, (uint8_t)c, 0};
    assert(femu_gcp_safe_text(seq, 4) == femu_gcp_safe_byte(226, 128, c));
    seq[2] = 129;
    assert(femu_gcp_safe_text(seq, 4) == femu_gcp_safe_byte(226, 129, c));
    seq[2] = 194;
    assert(femu_gcp_safe_text(seq + 2, 2) == femu_gcp_safe_byte(0, 194, c));
    assert(femu_gcp_safe_text(seq + 3, 1) == femu_gcp_safe_byte(0, 0, c));
    assert(femu_gcp_safe_text(seq + 4, 0));
    uint8_t first[] = {226, 128, (uint8_t)c};
    assert(femu_gcp_safe_text(first, 3) == (c >= 32 && c != 127 && c != 142 && c != 143 && (c < 170 || c > 174)));
    assert(femu_gcp_safe_byte(225, 128, c) == (c >= 32 && c != 127));
    assert(femu_gcp_safe_byte(227, 129, c) == (c >= 32 && c != 127));
    uint8_t malformed[] = {0xc0, (uint8_t)c};
    assert(!femu_utf8_validate(malformed, 2));
  }
  uint8_t id[32];
  const uint8_t terminated[] = "abc123";
  assert(femu_gcp_project_id_valid(terminated, 6));
  assert(femu_gcp_token_valid(terminated, 6));
  for (size_t n = 0; n <= sizeof id; n++) {
    memset(id, 'a', sizeof id);
    assert(femu_gcp_project_id_valid(id, n) == (n >= 6 && n <= 30));
  }
  assert(!femu_gcp_token_valid(id, 0));
  for (unsigned c = 0; c <= 255; c++) {
    for (size_t i = 0; i < 6; i++) {
      memset(id, 'a', sizeof id);
      id[i] = (uint8_t)c;
      bool valid = (c >= 'a' && c <= 'z') || (i && c >= '0' && c <= '9') || (i && i < 5 && c == '-');
      assert(femu_gcp_project_id_valid(id, 6) == valid);
      assert(femu_gcp_token_valid(id, 6) == (c > 32 && c < 127 && c != '"' && c != '\\' && c != 39));
    }
    assert(!!femu_init_escape(c, true) == (c < 32 || c == 127 || c == '"' || c == '\\'));
  }
  for (unsigned i = 0; i <= 999; i++)
    assert(femu_gcp_status(i) == (i == 401 ? 2 : i >= 200 && i <= 299 ? 1 : 0));
  for (int i = -1; i <= 11; i++) assert(femu_gcp_totp_interval(i) == (i >= 0 && i <= 10));
  for (unsigned i = 0; i < 8; i++) {
    assert(femu_gcp_secret_key(i & 1, i & 2, i & 4) == (i != 0));
    assert(femu_gcp_enforcement(i & 1, i & 2) == (i & 1 ? 2U : i & 2 ? 1U : 0U));
  }
  for (unsigned a = 47; a <= 58; a++)
    for (unsigned b = 47; b <= 58; b++)
      for (unsigned c = 47; c <= 58; c++) {
        unsigned expected = a >= '1' && a <= '5' && b >= '0' && b <= '9' && c >= '0' && c <= '9'
                          ? (a - '0') * 100 + (b - '0') * 10 + c - '0' : 0;
        assert(femu_gcp_http_code(a, b, c) == expected);
      }
  for (unsigned i = 0; i < 4; i++)
    assert(femu_gcp_bucket(i & 1, i & 2) == i);
}
