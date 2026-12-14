#ifndef FEMU_RULES_REPORT_H
#define FEMU_RULES_REPORT_H

#include "femu_services.h"

femu_cel_err_t femu_rules_evaluate(femu_services_t *svc, const femu_cel_ruleset_t *rules,
                                   femu_slice_t project, femu_cel_eval_req_t *req,
                                   femu_arena_t *arena, femu_cel_eval_res_t *res);

femu_svc_err_t femu_rules_replay_get(femu_services_t *svc, femu_slice_t name, const femu_cel_auth_t *auth,
                                     femu_i128_t now, femu_cel_coverage_t *coverage, femu_arena_t *arena);

bool femu_rules_auth_from_claims(const femu_json_val_t *claims, femu_arena_t *arena, femu_cel_auth_t *out_auth);

#endif
