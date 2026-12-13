#include <assert.h>
#include <stdint.h>
#include "femu_host_guard.h"

void proof_host_guard(void) {
  /* Port validation boundaries */
  assert(femu_host_port_ok((const uint8_t *)"0", 1U));
  assert(femu_host_port_ok((const uint8_t *)"000080", 6U));
  assert(femu_host_port_ok((const uint8_t *)"8080", 4U));
  assert(femu_host_port_ok((const uint8_t *)"65535", 5U));
  assert(!femu_host_port_ok((const uint8_t *)"65536", 5U));
  assert(!femu_host_port_ok((const uint8_t *)"", 0U));
  assert(!femu_host_port_ok((const uint8_t *)"80a", 3U));

  /* IPv4 validation boundaries (leading zeros rejected) */
  assert(femu_host_is_ipv4((const uint8_t *)"127.0.0.1", 9U));
  assert(femu_host_is_ipv4((const uint8_t *)"10.0.2.2", 8U));
  assert(femu_host_is_ipv4((const uint8_t *)"255.255.255.255", 15U));
  assert(!femu_host_is_ipv4((const uint8_t *)"01.2.3.4", 8U));
  assert(!femu_host_is_ipv4((const uint8_t *)"256.0.0.1", 9U));
  assert(!femu_host_is_ipv4((const uint8_t *)"1.2.3", 5U));

  /* Host name normalization and entry parsing */
  char norm[FEMU_HOST_MAX_NAME_BYTES + 1U];
  size_t nlen = 0U;
  assert(femu_host_normalize_name((const uint8_t *)"Example.COM.", 12U, norm, sizeof(norm), &nlen));
  assert(nlen == 11U && norm[0] == 'e' && norm[10] == 'm');
  assert(!femu_host_normalize_name((const uint8_t *)"a..b", 4U, norm, sizeof(norm), &nlen));
  assert(!femu_host_normalize_name((const uint8_t *)".a", 2U, norm, sizeof(norm), &nlen));
  assert(!femu_host_normalize_name((const uint8_t *)"a:80", 4U, norm, sizeof(norm), &nlen));

  femu_host_entry_t e;
  assert(femu_host_parse_entry((const uint8_t *)"*", 1U, &e) == FEMU_HOST_PARSE_OK && e.kind == FEMU_HOST_ANY);
  assert(femu_host_parse_entry((const uint8_t *)"127.0.0.1", 9U, &e) == FEMU_HOST_PARSE_ERR_IP);
  assert(femu_host_parse_entry((const uint8_t *)".Corp.Example.", 14U, &e) == FEMU_HOST_PARSE_OK &&
         e.kind == FEMU_HOST_SUFFIX && e.len == 13U);

  /* Policy admission: defaults, single-label, suffix, exact */
  femu_host_policy_t pol;
  pol.single_label = false;
  pol.count = 0U;
  pol.cap = 0U;
  pol.entries = NULL;
  assert(femu_host_policy_admits_name(&pol, "localhost", 9U));
  assert(femu_host_policy_admits_name(&pol, "a.localhost", 11U));
  assert(femu_host_policy_admits_name(&pol, "host.docker.internal", 20U));
  assert(!femu_host_policy_admits_name(&pol, "internal", 8U));
  assert(!femu_host_policy_admits_name(&pol, "evil.com", 8U));
  assert(!femu_host_policy_admits_name(&pol, "fireemu", 7U));
  pol.single_label = true;
  assert(femu_host_policy_admits_name(&pol, "fireemu", 7U));
  pol.single_label = false;
  pol.entries = &e;
  pol.count = 1U;
  pol.cap = 1U;
  assert(femu_host_policy_admits_name(&pol, "corp.example", 12U));
  assert(femu_host_policy_admits_name(&pol, "api.corp.example", 16U));
  assert(!femu_host_policy_admits_name(&pol, "badcorp.example", 15U));
}
