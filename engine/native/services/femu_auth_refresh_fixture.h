#ifndef FEMU_AUTH_REFRESH_FIXTURE_H
#define FEMU_AUTH_REFRESH_FIXTURE_H

#include <stdint.h>
#include "pal.h"
#include "femu_oidc_refresh_budget.h"

static uint64_t g_oidc_refresh_row_limit = FEMU_OIDC_REFRESH_MAX_ROWS;
static uint64_t g_oidc_refresh_byte_limit = FEMU_OIDC_REFRESH_MAX_BYTES;
static uint32_t g_oidc_refresh_fail_in;

void femu_auth_test_oidc_refresh_limits(uint64_t rows, uint64_t bytes, unsigned fail_in)
  _ensures(g_oidc_refresh_row_limit == rows && g_oidc_refresh_byte_limit == bytes && g_oidc_refresh_fail_in == fail_in)
{
  g_oidc_refresh_row_limit = rows;
  g_oidc_refresh_byte_limit = bytes;
  g_oidc_refresh_fail_in = fail_in;
}

#endif
