#include "femu_ps_delivery.h"
#include <stdlib.h>
#include <string.h>
/* Stub: the tests of PS-4 are written first. */
void femu_ps_message_id(uint64_t counter, char out[FEMU_PS_MESSAGE_ID_LEN + 1U]) { (void)counter; out[0] = 0; }
void femu_ps_published_init(femu_ps_published_t *published) { memset(published, 0, sizeof(*published)); }
void femu_ps_published_free(femu_ps_published_t *published) { (void)published; }
bool femu_ps_prepare_publish(femu_ps_registry_t *reg, femu_slice_t topic, const femu_ps_message_t *messages, size_t count, const femu_slice_t *chosen_ids, int64_t now_nanos, femu_ps_prepared_t **out, femu_ps_error_t *err) { (void)reg; (void)topic; (void)messages; (void)count; (void)chosen_ids; (void)now_nanos; (void)out; (void)err; return false; }
femu_ps_stored_t *const *femu_ps_prepared_messages(const femu_ps_prepared_t *prepared, size_t *count) { (void)prepared; (void)count; return NULL; }
void femu_ps_prepared_free(femu_ps_prepared_t *prepared) { (void)prepared; }
bool femu_ps_commit_prepared(femu_ps_registry_t *reg, const femu_ps_prepared_t *prepared, int64_t now_nanos, femu_ps_published_t *out, femu_ps_error_t *err) { (void)reg; (void)prepared; (void)now_nanos; (void)out; (void)err; return false; }
bool femu_ps_publish(femu_ps_registry_t *reg, femu_slice_t topic, const femu_ps_message_t *messages, size_t count, int64_t now_nanos, femu_ps_published_t *out, femu_ps_error_t *err) { (void)reg; (void)topic; (void)messages; (void)count; (void)now_nanos; (void)out; (void)err; return false; }
bool femu_ps_publish_with_message_ids(femu_ps_registry_t *reg, femu_slice_t topic, const femu_ps_message_t *messages, const femu_slice_t *message_ids, size_t count, int64_t now_nanos, femu_ps_published_t *out, femu_ps_error_t *err) { (void)reg; (void)topic; (void)messages; (void)message_ids; (void)count; (void)now_nanos; (void)out; (void)err; return false; }
void femu_ps_debug_set_message_counter(femu_ps_registry_t *reg, uint64_t counter) { (void)reg; (void)counter; }
uint64_t femu_ps_debug_message_counter(const femu_ps_registry_t *reg) { (void)reg; return 0; }
