#include "femu_ps_delivery.h"
#include <stdlib.h>
#include <string.h>
/* Stub: the tests of PS-4 are written first. */
uint64_t femu_ps_splitmix_next_state(uint64_t state) { (void)state; return 0; }
bool femu_ps_retention_fits(uint64_t entries, uint64_t retained, uint64_t count, uint64_t bytes) { (void)entries; (void)retained; (void)count; (void)bytes; return false; }
uint32_t femu_ps_index_capacity(uint32_t outstanding) { (void)outstanding; return 0; }
bool femu_ps_ct_equal(_array const uint8_t *a, _array const uint8_t *b, size_t len) { (void)a; (void)b; (void)len; return false; }
femu_ps_stored_t *femu_ps_stored_new(const femu_ps_message_t *message, femu_slice_t message_id, int64_t publish_nanos) { (void)message; (void)message_id; (void)publish_nanos; return NULL; }
femu_ps_stored_t *femu_ps_stored_retain(femu_ps_stored_t *stored) { (void)stored; return NULL; }
void femu_ps_stored_release(femu_ps_stored_t *stored) { (void)stored; }
femu_ps_sub_state_t *femu_ps_sub_state_new(void) { return femu_ps_alloc(8U); }
void femu_ps_sub_state_free(femu_ps_sub_state_t *state) { free(state); }
void femu_ps_sub_set_push_minimum(femu_ps_sub_state_t *state, int64_t nanos) { (void)state; (void)nanos; }
int64_t femu_ps_sub_push_minimum(const femu_ps_sub_state_t *state) { (void)state; return 0; }
uint8_t femu_ps_sub_lease_clock(const femu_ps_subscription_config_t *config) { (void)config; return 0; }
int64_t femu_ps_sub_redelivery_backoff(const femu_ps_subscription_config_t *config, uint32_t delivery_attempt, int64_t push_minimum_nanos) { (void)config; (void)delivery_attempt; (void)push_minimum_nanos; return 0; }
bool femu_ps_sub_ensure_enqueue_capacity(const femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config, femu_ps_stored_t *const *batch, size_t count, const femu_ps_filter_t *filter, femu_ps_error_t *err) { (void)state; (void)config; (void)batch; (void)count; (void)filter; (void)err; return false; }
bool femu_ps_sub_reserve(femu_ps_sub_state_t *state, size_t extra, femu_ps_error_t *err) { (void)state; (void)extra; (void)err; return false; }
bool femu_ps_sub_enqueue(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config, femu_ps_stored_t *stored, femu_ps_times_t times, femu_ps_error_t *err) { (void)state; (void)config; (void)stored; (void)times; (void)err; return false; }
bool femu_ps_sub_has_pending(const femu_ps_sub_state_t *state, femu_ps_times_t times) { (void)state; (void)times; return false; }
bool femu_ps_sub_next_available_at(const femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config, int64_t *at) { (void)state; (void)config; (void)at; return false; }
bool femu_ps_sub_next_pull_deadline(const femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config, femu_ps_times_t times, int64_t *at) { (void)state; (void)config; (void)times; (void)at; return false; }
size_t femu_ps_sub_outstanding_count(const femu_ps_sub_state_t *state) { (void)state; return 0; }
size_t femu_ps_sub_entry_count(const femu_ps_sub_state_t *state) { (void)state; return 0; }
uint64_t femu_ps_sub_retained_bytes(const femu_ps_sub_state_t *state) { (void)state; return 0; }
size_t femu_ps_sub_pending_forward_count(const femu_ps_sub_state_t *state) { (void)state; return 0; }
void femu_ps_sub_retention_accounting(const femu_ps_sub_state_t *state, size_t *unacked, uint64_t *unacked_bytes, uint64_t *acked_bytes) { (void)state; (void)unacked; (void)unacked_bytes; (void)acked_bytes; }
bool femu_ps_sub_oldest_unacked_publish_time(const femu_ps_sub_state_t *state, int64_t *publish_nanos) { (void)state; (void)publish_nanos; return false; }
void femu_ps_sub_expire_deadlines(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config, femu_ps_times_t times) { (void)state; (void)config; (void)times; }
void femu_ps_pull_result_init(femu_ps_pull_result_t *result) { memset(result, 0, sizeof(*result)); }
void femu_ps_pull_result_free(femu_ps_pull_result_t *result) { (void)result; }
bool femu_ps_sub_pull(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config, femu_ps_times_t times, const femu_ps_pull_options_t *options, femu_ps_pull_result_t *result, femu_ps_error_t *err) { (void)state; (void)config; (void)times; (void)options; (void)result; (void)err; return false; }
size_t femu_ps_sub_acknowledge(femu_ps_sub_state_t *state, const femu_slice_t *ack_ids, size_t count) { (void)state; (void)ack_ids; (void)count; return 0; }
void femu_ps_sub_modify_ack_deadline(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config, femu_slice_t ack_id, uint32_t seconds, femu_ps_times_t times) { (void)state; (void)config; (void)ack_id; (void)seconds; (void)times; }
bool femu_ps_sub_complete_forward(femu_ps_sub_state_t *state, femu_slice_t message_id) { (void)state; (void)message_id; return false; }
void femu_ps_sub_convert_to_lease_clock(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config, femu_ps_times_t times) { (void)state; (void)config; (void)times; }
bool femu_ps_sub_is_outstanding(const femu_ps_sub_state_t *state, femu_slice_t ack_id) { (void)state; (void)ack_id; return false; }
void femu_ps_broker_init(femu_ps_broker_t *broker, uint64_t seed) { memset(broker, 0, sizeof(*broker)); (void)seed; }
void femu_ps_broker_reset(femu_ps_broker_t *broker) { (void)broker; }
void femu_ps_broker_next_ack_id(femu_ps_broker_t *broker, char out[FEMU_PS_ACK_ID_LEN + 1U]) { (void)broker; out[0] = 0; }
void femu_ps_set_seed(femu_ps_registry_t *reg, uint64_t seed) { (void)reg; (void)seed; }
void femu_ps_set_push_minimum_redelivery_interval(femu_ps_registry_t *reg, int64_t nanos) { (void)reg; (void)nanos; }
int64_t femu_ps_push_minimum_redelivery_interval(const femu_ps_registry_t *reg) { (void)reg; return 0; }
bool femu_ps_pull(femu_ps_registry_t *reg, femu_slice_t subscription, const femu_ps_pull_request_t *request, femu_ps_times_t times, femu_ps_pull_result_t *result, femu_ps_error_t *err) { (void)reg; (void)subscription; (void)request; (void)times; (void)result; (void)err; return false; }
bool femu_ps_acknowledge(femu_ps_registry_t *reg, femu_slice_t subscription, const femu_slice_t *ack_ids, size_t count, size_t *acked, femu_ps_error_t *err) { (void)reg; (void)subscription; (void)ack_ids; (void)count; (void)acked; (void)err; return false; }
bool femu_ps_modify_ack_deadline(femu_ps_registry_t *reg, femu_slice_t subscription, const femu_slice_t *ack_ids, size_t count, uint32_t seconds, femu_ps_times_t times, femu_ps_error_t *err) { (void)reg; (void)subscription; (void)ack_ids; (void)count; (void)seconds; (void)times; (void)err; return false; }
bool femu_ps_modify_ack_deadlines(femu_ps_registry_t *reg, femu_slice_t subscription, const femu_slice_t *ack_ids, const uint32_t *seconds, size_t count, femu_ps_times_t times, femu_ps_error_t *err) { (void)reg; (void)subscription; (void)ack_ids; (void)seconds; (void)count; (void)times; (void)err; return false; }
bool femu_ps_retain_outstanding_ack_ids(femu_ps_registry_t *reg, femu_slice_t subscription, femu_slice_t *ack_ids, size_t *count, femu_ps_times_t times, femu_ps_error_t *err) { (void)reg; (void)subscription; (void)ack_ids; (void)count; (void)times; (void)err; return false; }
bool femu_ps_expire_lapsed(femu_ps_registry_t *reg, femu_slice_t subscription, femu_ps_times_t times, femu_ps_error_t *err) { (void)reg; (void)subscription; (void)times; (void)err; return false; }
void femu_ps_expire_all(femu_ps_registry_t *reg, femu_ps_times_t times) { (void)reg; (void)times; }
bool femu_ps_convert_to_lease_clock(femu_ps_registry_t *reg, femu_slice_t subscription, femu_ps_times_t times, femu_ps_error_t *err) { (void)reg; (void)subscription; (void)times; (void)err; return false; }
bool femu_ps_complete_dead_letter(femu_ps_registry_t *reg, femu_slice_t subscription, femu_slice_t message_id, bool *completed, femu_ps_error_t *err) { (void)reg; (void)subscription; (void)message_id; (void)completed; (void)err; return false; }
bool femu_ps_next_deadline(const femu_ps_registry_t *reg, femu_ps_times_t times, int64_t *delivery_nanos) { (void)reg; (void)times; (void)delivery_nanos; return false; }
bool femu_ps_snapshot_source(const femu_ps_registry_t *reg, femu_slice_t subscription, femu_ps_snapshot_source_t *out, femu_ps_error_t *err) { (void)reg; (void)subscription; (void)out; (void)err; return false; }
void femu_ps_sub_debug_set_retained_bytes(femu_ps_sub_state_t *state, uint64_t bytes) { (void)state; (void)bytes; }
bool femu_ps_sub_debug_scan_next_deadline(const femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config, femu_ps_times_t times, int64_t *at) { (void)state; (void)config; (void)times; (void)at; return false; }
void femu_ps_sub_debug_fingerprint(const femu_ps_sub_state_t *state, femu_ps_buf_t *out) { (void)state; (void)out; }
