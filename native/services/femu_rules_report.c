#include "femu_server.h"

/* Rules reports (coverage and evaluation reports of the Security Rules): the entries `femu_rules_report_control_route`
 * and `femu_rules_report_data_route` of the server's extra-route tables (`femu_server.h`). They decline every request
 * until their routes are written. */

bool femu_rules_report_control_route(femu_server_t *srv,
                                     const femu_http1_req_t *req,
                                     bool control_token_ok,
                                     femu_i128_t now,
                                     femu_server_route_reply_t *reply) {
  (void)srv;
  (void)req;
  (void)control_token_ok;
  (void)now;
  (void)reply;
  return false;
}

bool femu_rules_report_data_route(femu_server_t *srv,
                                  const femu_http1_req_t *req,
                                  bool control_token_ok,
                                  femu_i128_t now,
                                  femu_server_route_reply_t *reply) {
  (void)srv;
  (void)req;
  (void)control_token_ok;
  (void)now;
  (void)reply;
  return false;
}
