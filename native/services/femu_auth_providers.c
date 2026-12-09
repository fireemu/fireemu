#include "femu_auth_internal.h"

/* Auth routes of this file: the entry `femu_auth_providers_route` of the extra-route table in `femu_auth.c`
 * (`femu_auth_internal.h`). It declines every request until its routes are written. */

bool femu_auth_providers_route(femu_services_t *svc,
                               const femu_http1_req_t *req,
                               const femu_rest_path_t *rp,
                               const femu_qparams_t *qp,
                               femu_slice_t default_project_id,
                               bool admin_bypass,
                               femu_i128_t now,
                               femu_arena_t *arena,
                               uint16_t *out_status,
                               const char **out_reason,
                               const char **out_content_type,
                               femu_slice_t *out_body) {
  (void)svc;
  (void)req;
  (void)rp;
  (void)qp;
  (void)default_project_id;
  (void)admin_bypass;
  (void)now;
  (void)arena;
  (void)out_status;
  (void)out_reason;
  (void)out_content_type;
  (void)out_body;
  return false;
}
