#ifndef FEMU_FS_WEBCHANNEL_WRITE_H
#define FEMU_FS_WEBCHANNEL_WRITE_H

#include "femu_services.h"

bool femu_services_wc_write_step(femu_services_t *svc,
                                     femu_grpc_write_stream_t *ws,
                                     femu_slice_t auth_header,
                                     femu_slice_t json,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint32_t *out_grpc_status,
                                     const char **out_grpc_msg,
                                     uint8_t **out_framed_heap,
                                     size_t *out_framed_len,
                                     bool *out_mutated);

#endif
