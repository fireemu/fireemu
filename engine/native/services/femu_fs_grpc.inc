#include "femu_fs_realtime.h"

/* --- `h2c` gRPC Unary, Server-Streaming, & Bidirectional (`Listen` / `Write`) Dispatchers --- */

_Static_assert(FEMU_SVC_OK == 0 && FEMU_SVC_ERR_OOM == 1 && FEMU_SVC_ERR_INVALID_ARGUMENT == 2 &&
               FEMU_SVC_ERR_NOT_FOUND == 3 && FEMU_SVC_ERR_ALREADY_EXISTS == 4 && FEMU_SVC_ERR_FAILED_PRECONDITION == 5 &&
               FEMU_SVC_ERR_ABORTED == 6 && FEMU_SVC_ERR_PERMISSION_DENIED == 7 && FEMU_SVC_ERR_UNAUTHENTICATED == 8 &&
               FEMU_SVC_ERR_RESOURCE_EXHAUSTED == 9 && FEMU_SVC_ERR_UNIMPLEMENTED == 10 &&
               FEMU_SVC_ERR_CONTENTION == 11 && FEMU_SVC_ERR_DEADLOCK == 12, "Firestore service status mapping");
_Static_assert(FEMU_GRPC_OK == 0 && FEMU_GRPC_INVALID_ARGUMENT == 3 && FEMU_GRPC_NOT_FOUND == 5 &&
               FEMU_GRPC_RESOURCE_EXHAUSTED == 8 && FEMU_GRPC_ABORTED == 10 &&
               FEMU_GRPC_UNIMPLEMENTED == 12 && FEMU_GRPC_INTERNAL == 13, "gRPC status codes");

static uint32_t svc_err_to_grpc_code(const femu_services_t *svc, femu_svc_err_t err, const char **out_msg) {
  switch (err) {
    case FEMU_SVC_OK:                     *out_msg = ""; break;
    case FEMU_SVC_ERR_INVALID_ARGUMENT:   *out_msg = fs_err_text(svc, err, "Invalid argument"); break;
    case FEMU_SVC_ERR_NOT_FOUND:          *out_msg = fs_err_text(svc, err, "Document not found"); break;
    case FEMU_SVC_ERR_ALREADY_EXISTS:     *out_msg = fs_err_text(svc, err, "Document already exists"); break;
    case FEMU_SVC_ERR_PERMISSION_DENIED:
      *out_msg = fs_err_text(svc, err, "Missing or insufficient permissions.");
      break;
    case FEMU_SVC_ERR_RESOURCE_EXHAUSTED: *out_msg = fs_err_text(svc, err, "Resource exhausted"); break;
    case FEMU_SVC_ERR_FAILED_PRECONDITION:*out_msg = fs_err_text(svc, err, "Precondition failed"); break;
    case FEMU_SVC_ERR_ABORTED:            *out_msg = fs_err_text(svc, err, "Transaction aborted"); break;
    case FEMU_SVC_ERR_CONTENTION:         *out_msg = FS_TX_TOO_MUCH_CONTENTION; break;
    case FEMU_SVC_ERR_DEADLOCK:           *out_msg = FS_TX_CROSS_TRANSACTION_CONTENTION; break;
    case FEMU_SVC_ERR_UNIMPLEMENTED:      *out_msg = "Unimplemented"; break;
    case FEMU_SVC_ERR_UNAUTHENTICATED:    *out_msg = fs_err_text(svc, err, "Unauthenticated"); break;
    default:                              *out_msg = "Internal error"; break;
  }
  return femu_fs_grpc_status(err);
}

static bool sbuf_put_grpc_frame(svc_buf_t *wire, const uint8_t *pb_ptr, size_t pb_len) {
  uint32_t action = femu_fs_frame_action(pb_len, wire->listen_sink != NULL, FEMU_LISTEN_BLOCK_BYTES);
  if (action == 2U) {
    wire->oom = true;
    return false;
  }
  if (wire->listen_sink) {
    if (action == 1U) return false;
    if (femu_listen_block_full(wire->len, pb_len + 5U, FEMU_LISTEN_BLOCK_BYTES)) {
      if (!wire->listen_sink->append(wire->listen_sink->ctx, wire->buf, wire->len)) return false;
      wire->len = 0U;
    }
  }
  uint8_t hdr[5];
  femu_grpc_write_frame_header(hdr, 0U, (uint32_t)pb_len);
  if (!sbuf_put(wire, hdr, 5U)) return false;
  return pb_len == 0U || sbuf_put(wire, pb_ptr, pb_len);
}

static bool sbuf_finish_heap(svc_buf_t *b, uint8_t **out_heap, size_t *out_len) {
  if (b->oom || (b->arena && !b->own_heap)) {
    sbuf_free(b);
    *out_heap = NULL;
    *out_len = 0U;
    return false;
  }
  if (b->buf == NULL) {
    b->buf = (uint8_t *)malloc(1U);
    if (b->buf == NULL) {
      *out_heap = NULL;
      *out_len = 0U;
      return false;
    }
  }
  *out_heap = b->buf;
  *out_len = b->len;
  b->buf = NULL;
  b->len = 0U;
  b->cap = 0U;
  return true;
}

/* Parse `"projects/{proj}/databases/{db}"` */
static bool parse_database_resource_name(femu_slice_t db_res,
                                         femu_slice_t *out_proj,
                                         femu_slice_t *out_db) {
  femu_slice_t project, database;
  if (!fs_resource_database(db_res, &project, &database) ||
      !femu_fs_resource_bound(db_res.len, project.len, database.len, false)) return false;
  *out_proj = project;
  *out_db = database;
  return true;
}

/* Parse `"projects/{proj}/databases/{db}/documents[/{parent_doc}]"` */
static bool parse_parent_resource_name(femu_slice_t parent_res,
                                       femu_slice_t *out_proj,
                                       femu_slice_t *out_db,
                                       femu_slice_t *out_parent_rel) {
  femu_slice_t project, database;
  if (!fs_resource_database(parent_res, &project, &database)) return false;
  size_t after_docs = femu_fs_resource_bound(parent_res.len, project.len, database.len, true);
  if (!after_docs || !femu_svc_prefix(parent_res.ptr + (after_docs - 10U), 10U, (const uint8_t *)"/documents", 10U)) return false;
  *out_proj = project;
  *out_db = database;
  if (after_docs == parent_res.len) {
    *out_parent_rel = femu_slice_from_cstr("");
    return true;
  }
  if (parent_res.ptr[after_docs] != '/' || after_docs + 1U >= parent_res.len) return false;
  femu_slice_t rel =
      femu_slice_from_bytes(parent_res.ptr + after_docs + 1U, parent_res.len - after_docs - 1U);
  /* Parent document relative path must have an even number of segments (`col/doc[/col/doc...]`) */
  if (!femu_fs_nonempty_segments(rel.ptr, rel.len) || femu_fs_resource_slashes(rel.ptr, rel.len) % 2U != 1U) return false;
  *out_parent_rel = rel;
  return true;
}

static bool pb_parse_timestamp(femu_slice_t pb, bool read_selector, femu_timestamp_t *out_ts) {
  memset(out_ts, 0, sizeof(*out_ts));
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    uint32_t field = femu_fs_rpc_timestamp_field(fno, wt);
    if (field != 0U) {
      uint64_t tv = 0ULL;
      uint32_t tvn = 0U;
      if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &tv, &tvn) != 0U) {
        return false;
      }
      if (field == 1U) out_ts->seconds = femu_fs_rpc_int64(tv);
      else {
        uint64_t nanos = femu_fs_rpc_nanos(tv, read_selector);
        if (nanos > UINT32_MAX) return false;
        out_ts->nanos = (uint32_t)nanos;
      }
      pos = tvn;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  return true;
}

static bool pb_parse_timestamp_msg(femu_slice_t pb, femu_timestamp_t *out_ts) {
  return pb_parse_timestamp(pb, false, out_ts);
}

static bool pb_parse_int64_wrapper(femu_slice_t pb, int64_t *out_val) {
  *out_val = 0LL;
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (femu_fs_rpc_wrapper(fno, wt, false, lim - pos) == 1U) {
      uint64_t v = 0ULL;
      uint32_t vn = 0U;
      if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &v, &vn) != 0U) {
        return false;
      }
      *out_val = femu_fs_rpc_int64(v);
      pos = vn;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  return true;
}

static bool pb_parse_int32_wrapper(femu_slice_t pb, int32_t *out_val) {
  int64_t v64 = 0LL;
  if (!pb_parse_int64_wrapper(pb, &v64)) return false;
  *out_val = (int32_t)femu_fs_pb_int32((uint64_t)v64);
  return true;
}

static bool pb_parse_double_wrapper(femu_slice_t pb, double *out_val) {
  *out_val = 0.0;
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    uint32_t action = femu_fs_rpc_wrapper(fno, wt, true, lim - pos);
    if (action == 2U) return false;
    if (action == 1U) {
      memcpy(out_val, pb.ptr + pos, 8U);
      pos += 8U;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  return true;
}

static bool pb_parse_mask_msg(femu_slice_t pb, femu_arena_t *arena, femu_fs_mask_t *out_mask) {
  memset(out_mask, 0, sizeof(*out_mask));
  size_t cnt = 0U;
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (fno == 1U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      cnt++;
      pos = pl;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  if (cnt > 0U) {
    size_t slots = femu_fs_rpc_array_slots(cnt, SIZE_MAX / sizeof(femu_slice_t));
    if (!slots) return false;
    femu_slice_t *arr = (femu_slice_t *)femu_arena_alloc(arena, slots * sizeof(femu_slice_t));
    if (arr == NULL) return false;
    size_t idx = 0U;
    pos = 0U;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        return false;
      }
      pos = next;
      if (fno == 1U && wt == 2U) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          return false;
        }
        arr[idx++] = femu_slice_from_bytes(pb.ptr + pf, (size_t)(pl - pf));
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) {
          return false;
        }
        pos = sn;
      }
    }
    out_mask->field_paths = arr;
    out_mask->count = idx;
  }
  /* Same grammar as the REST masks: a malformed path is INVALID_ARGUMENT. */
  return fs_mask_paths_are_valid(out_mask);
}

static bool pb_parse_precond_msg(femu_slice_t pb, femu_fs_precond_t *out_pc) {
  memset(out_pc, 0, sizeof(*out_pc));
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    uint32_t action = femu_fs_rpc_precondition(fno, wt, out_pc->has_exists, out_pc->has_update_time);
    if (action == 3U) return false;
    if (action == 1U) {
      uint64_t v = 0ULL;
      uint32_t vn = 0U;
      if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &v, &vn) != 0U) {
        return false;
      }
      out_pc->has_exists = true;
      out_pc->exists = (v != 0ULL);
      pos = vn;
    } else if (action == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &pf, &pl) != 0U ||
          !pb_parse_timestamp_msg(femu_slice_from_bytes(pb.ptr + pf, (size_t)(pl - pf)), &out_pc->update_time)) {
        return false;
      }
      out_pc->has_update_time = true;
      pos = pl;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  return true;
}

static bool pb_decode_field_ref(femu_slice_t pb, femu_arena_t *arena, femu_slice_t *out_fp) {
  *out_fp = femu_slice_from_cstr("");
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (fno == 2U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      *out_fp = femu_svc_arena_dup(arena, femu_slice_from_bytes(pb.ptr + pf, (size_t)(pl - pf)));
      if (!femu_fs_rpc_reference_copied(pf, pl, lim, out_fp->ptr != NULL)) return false;
      pos = pl;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  return true;
}

static bool pb_parse_field_ref_msg(femu_slice_t pb, femu_arena_t *arena, femu_slice_t *out_fp) {
  if (!pb_decode_field_ref(pb, arena, out_fp)) return false;
  return out_fp->len != 0U || femu_svc_request_refuse(&s_fs_decode_detail, FS_DECODE_EMPTY_PATH);
}

static bool pb_parse_tx_options_msg(femu_slice_t pb,
                                    bool default_read_only,
                                    femu_arena_t *arena,
                                    parsed_tx_opts_t *out) {
  memset(out, 0, sizeof(*out));
  out->is_read_only = default_read_only;
  bool seen_ro = false, seen_rw = false;
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    uint32_t mode = femu_fs_rpc_tx_option(fno, wt, seen_ro, seen_rw);
    if (mode == 1U) return false;
    if (mode == 2U) {
      /* `ReadOnly read_only = 2` (`google.protobuf.Timestamp read_time = 2`) */
      seen_ro = true;
      out->is_read_only = true;
      out->mode_read_only = true;
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      pos = pl;
      uint32_t sp = pf;
      while (sp < pl) {
        uint32_t sf = 0U, sn = 0U;
        uint8_t sw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, sp, pl, &sf, &sw, &sn) != 0U) {
          return false;
        }
        sp = sn;
        if (sf == 2U && sw == 2U) {
          uint32_t tpf = 0U, tpl = 0U;
          femu_timestamp_t rts;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb.ptr, lim, sp, pl, &tpf, &tpl) != 0U ||
              !pb_parse_timestamp_msg(femu_slice_from_bytes(pb.ptr + tpf, (size_t)(tpl - tpf)), &rts)) {
            return false;
          }
          out->has_read_time = true;
          out->read_time_ns = femu_i128_from_sec_nanos(rts.seconds, rts.nanos);
          sp = tpl;
        } else {
          uint32_t ssn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, sw, sp, pl, &ssn) != 0U) {
            return false;
          }
          sp = ssn;
        }
      }
    } else if (mode == 3U) {
      /* `ReadWrite read_write = 3` (`bytes retry_transaction = 1`) */
      seen_rw = true;
      out->is_read_only = false;
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      pos = pl;
      uint32_t sp = pf;
      while (sp < pl) {
        uint32_t sf = 0U, sn = 0U;
        uint8_t sw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, sp, pl, &sf, &sw, &sn) != 0U) {
          return false;
        }
        sp = sn;
        if (sf == 1U && sw == 2U) {
          uint32_t rpf = 0U, rpl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb.ptr, lim, sp, pl, &rpf, &rpl) != 0U) {
            return false;
          }
          out->retry_tok = femu_svc_arena_dup(arena, femu_slice_from_bytes(pb.ptr + rpf, (size_t)(rpl - rpf)));
          sp = rpl;
        } else if (sf == 2U && sw == 0U) {
          uint64_t value = 0U;
          uint32_t next = 0U;
          if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)pb.ptr, lim, sp, pl, &value, &next) != 0U ||
              !femu_fs_tx_mode_valid(value)) return false;
          out->concurrency_mode = (uint32_t)value;
          sp = next;
        } else {
          uint32_t ssn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, sw, sp, pl, &ssn) != 0U) {
            return false;
          }
          sp = ssn;
        }
      }
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  return true;
}

static bool pb_parse_array_value_msg(femu_slice_t pb, femu_arena_t *arena, femu_value_t *out_arr) {
  memset(out_arr, 0, sizeof(*out_arr));
  out_arr->kind = FEMU_VAL_ARRAY;
  femu_slice_t owned = femu_svc_arena_dup(arena, pb);
  if (pb.len > 0U && owned.ptr == NULL) return false;
  uint32_t pos = 0U, lim = (uint32_t)owned.len;
  size_t cnt = 0U;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (fno == 1U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      cnt++;
      pos = pl;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  if (cnt == 0U) return true;
  size_t slots = femu_fs_rpc_array_slots(cnt, SIZE_MAX / sizeof(femu_value_t));
  if (!slots) return false;
  femu_value_t *items = (femu_value_t *)femu_arena_alloc(arena, slots * sizeof(femu_value_t));
  if (items == NULL) return false;
  size_t idx = 0U;
  pos = 0U;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next);
    pos = next;
    if (fno == 1U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl);
      if (fs_decode_pb_value(
              femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf)), arena, &items[idx]) !=
          FEMU_CODEC_OK) {
        return false;
      }
      idx++;
      pos = pl;
    } else {
      uint32_t sn = 0U;
      (void)FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn);
      pos = sn;
    }
  }
  out_arr->u.array_val.items = items;
  out_arr->u.array_val.count = idx;
  return true;
}

static bool pb_parse_field_transform_msg(femu_slice_t pb,
                                         femu_arena_t *arena,
                                         femu_field_transform_t *out_tf) {
  memset(out_tf, 0, sizeof(*out_tf));
  femu_slice_t owned = femu_svc_arena_dup(arena, pb);
  if (pb.len > 0U && owned.ptr == NULL) return false;
  size_t seen_ops = 0U;
  uint32_t pos = 0U, lim = (uint32_t)owned.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    uint32_t action = femu_fs_rpc_transform_field(fno, wt);
    if (action == 1U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      out_tf->field_path = femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf));
      pos = pl;
    } else if (action == 2U) {
      uint64_t sv = 0ULL;
      uint32_t svn = 0U;
      if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &sv, &svn) != 0U ||
          sv != 1ULL) {
        return false;
      }
      out_tf->kind = FEMU_FT_REQUEST_TIME;
      seen_ops++;
      pos = svn;
    } else if (action == 3U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U ||
          fs_decode_pb_value(
              femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf)), arena, &out_tf->operand) !=
              FEMU_CODEC_OK) {
        return false;
      }
      if (out_tf->operand.kind != FEMU_VAL_INT64 && out_tf->operand.kind != FEMU_VAL_DOUBLE) {
        return false;
      }
      out_tf->kind = fno == 3U ? FEMU_FT_INCREMENT
                               : (fno == 4U ? FEMU_FT_MAXIMUM : FEMU_FT_MINIMUM);
      seen_ops++;
      pos = pl;
    } else if (action == 6U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U ||
          !pb_parse_array_value_msg(
              femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf)), arena, &out_tf->operand)) {
        return false;
      }
      out_tf->kind = (fno == 6U) ? FEMU_FT_APPEND_MISSING : FEMU_FT_REMOVE_ALL;
      seen_ops++;
      pos = pl;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  return femu_fs_rpc_transform_valid(out_tf->field_path.len, seen_ops);
}

static bool pb_parse_write_msg(femu_slice_t pb, femu_arena_t *arena, fs_write_op_t *out_op) {
  memset(out_op, 0, sizeof(*out_op));
  femu_slice_t owned = femu_svc_arena_dup(arena, pb);
  if (pb.len > 0U && owned.ptr == NULL) return false;

  /* First pass: count `update_transforms` (`7`) or `DocumentTransform.field_transforms` (`6.2`) */
  size_t utr_cnt = 0U;
  femu_slice_t tr_msg = femu_slice_from_bytes(NULL, 0U);
  bool has_tr_msg = false;
  uint32_t last_op = 0U;

  uint32_t pos = 0U, lim = (uint32_t)owned.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (femu_pb_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (femu_fs_rpc_write_field(fno, wt, true) != 0U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      if (fno == 7U) {
        utr_cnt++;
      } else {
        last_op = pf;
        has_tr_msg = fno == 6U;
        if (fno == 6U) {
          tr_msg = femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf));
        }
      }
      pos = pl;
    } else {
      uint32_t sn = 0U;
      if (femu_pb_skip((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  if (!femu_fs_rpc_write_valid(last_op, utr_cnt, has_tr_msg)) return false;

  femu_field_transform_t *utrs = NULL;
  size_t utr_idx = 0U;
  if (utr_cnt > 0U) {
    utrs = (femu_field_transform_t *)femu_arena_alloc(arena, utr_cnt * sizeof(femu_field_transform_t));
    if (utrs == NULL) return false;
  }

  pos = 0U;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    (void)femu_pb_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next);
    pos = next;
    if (femu_fs_rpc_write_field(fno, wt, false) != 0U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      femu_slice_t sl = femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf));
      pos = pl;
      if (!femu_fs_rpc_write_selected(fno, pf, last_op)) continue;
      if (fno == 1U) {
        out_op->kind = FEMU_WOP_UPDATE;
        if (!femu_fs_pb_to_doc_fields(sl, arena, &out_op->doc_name, &out_op->update_fields)) {
          return false;
        }
      } else if (fno == 2U) {
        out_op->kind = FEMU_WOP_DELETE;
        out_op->doc_name = sl;
      } else if (fno == 3U) {
        if (!pb_parse_mask_msg(sl, arena, &out_op->update_mask)) return false;
        out_op->has_update_mask = true;
      } else if (fno == 4U) {
        if (!pb_parse_precond_msg(sl, &out_op->precond)) return false;
        out_op->has_precond = (out_op->precond.has_exists || out_op->precond.has_update_time);
      } else if (fno == 5U) {
        out_op->kind = FEMU_WOP_VERIFY;
        out_op->doc_name = sl;
      } else if (fno == 6U) {
        out_op->kind = FEMU_WOP_TRANSFORM;
        /* Parse `DocumentTransform { 1: string document, 2: repeated FieldTransform field_transforms }` */
        size_t dt_cnt = 0U;
        uint32_t dp = 0U, dlim = (uint32_t)tr_msg.len;
        while (dp < dlim) {
          uint32_t df = 0U, dn = 0U;
          uint8_t dw = 0U;
          if (femu_pb_tag((uint8_t *)(uintptr_t)tr_msg.ptr, dlim, dp, dlim, &df, &dw, &dn) != 0U) {
            return false;
          }
          dp = dn;
          if (df == 1U && dw == 2U) {
            uint32_t dpf = 0U, dpl = 0U;
            if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)tr_msg.ptr, dlim, dp, dlim, &dpf, &dpl) != 0U) {
              return false;
            }
            out_op->doc_name = femu_slice_from_bytes(tr_msg.ptr + dpf, (size_t)(dpl - dpf));
            dp = dpl;
          } else if (df == 2U && dw == 2U) {
            uint32_t dpf = 0U, dpl = 0U;
            if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)tr_msg.ptr, dlim, dp, dlim, &dpf, &dpl) != 0U) {
              return false;
            }
            dt_cnt++;
            dp = dpl;
          } else {
            uint32_t dsn = 0U;
            if (femu_pb_skip((uint8_t *)(uintptr_t)tr_msg.ptr, dlim, dw, dp, dlim, &dsn) != 0U) {
              return false;
            }
            dp = dsn;
          }
        }
        if (!femu_fs_rpc_document_transform(out_op->doc_name.len, dt_cnt)) return false;
        femu_field_transform_t *dtfs =
            (femu_field_transform_t *)femu_arena_alloc(arena, dt_cnt * sizeof(femu_field_transform_t));
        if (dtfs == NULL) return false;
        size_t di = 0U;
        dp = 0U;
        while (dp < dlim) {
          uint32_t df = 0U, dn = 0U;
          uint8_t dw = 0U;
          (void)femu_pb_tag((uint8_t *)(uintptr_t)tr_msg.ptr, dlim, dp, dlim, &df, &dw, &dn);
          dp = dn;
          if (df == 2U && dw == 2U) {
            uint32_t dpf = 0U, dpl = 0U;
            (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)tr_msg.ptr, dlim, dp, dlim, &dpf, &dpl);
            if (!pb_parse_field_transform_msg(
                    femu_slice_from_bytes(tr_msg.ptr + dpf, (size_t)(dpl - dpf)), arena, &dtfs[di])) {
              return false;
            }
            di++;
            dp = dpl;
          } else {
            uint32_t dsn = 0U;
            (void)femu_pb_skip((uint8_t *)(uintptr_t)tr_msg.ptr, dlim, dw, dp, dlim, &dsn);
            dp = dsn;
          }
        }
        out_op->transforms = dtfs;
        out_op->transform_count = di;
      } else if (fno == 7U) {
        if (!pb_parse_field_transform_msg(sl, arena, &utrs[utr_idx])) return false;
        utr_idx++;
      }
    } else {
      uint32_t sn = 0U;
      if (femu_pb_skip((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  if (utr_cnt > 0U) {
    if (out_op->kind != FEMU_WOP_UPDATE) return false;
    out_op->transforms = utrs;
    out_op->transform_count = utr_idx;
  }
  return out_op->doc_name.len > 0U;
}

static bool encode_pb_write_result_msg(svc_buf_t *b, uint32_t field_no, const fs_staged_write_t *sw) {
  svc_buf_t sub;
  sbuf_init(&sub, b->arena, 64U);
  if (!sw->omit_update_time && !encode_pb_timestamp_msg(&sub, 1U, sw->update_time)) {
    sbuf_free(&sub);
    return false;
  }
  for (size_t t = 0U; t < sw->transform_result_count; t++) {
    svc_buf_t vb;
    sbuf_init(&vb, b->arena, 32U);
    if (!encode_pb_value_mode(&vb, &sw->transform_results[t], 0U, false) ||
        !sbuf_put_tag_len(&sub, 2U, vb.len) || !sbuf_put(&sub, vb.buf, vb.len)) {
      sbuf_free(&vb);
      sbuf_free(&sub);
      return false;
    }
    sbuf_free(&vb);
  }
  bool ok = sbuf_put_tag_len(b, field_no, sub.len) && sbuf_put(b, sub.buf, sub.len);
  sbuf_free(&sub);
  return ok;
}

#define FEMU_FS_FILTER_MAX_DEPTH 16U

static bool pb_parse_filter_msg(femu_slice_t pb,
                                femu_arena_t *arena,
                                uint32_t depth,
                                femu_query_filter_t *out) {
  if (depth > FEMU_FS_FILTER_MAX_DEPTH) return false;
  memset(out, 0, sizeof(*out));
  femu_slice_t owned = femu_svc_arena_dup(arena, pb);
  if (pb.len > 0U && owned.ptr == NULL) return false;
  size_t seen = 0U;
  uint32_t pos = 0U, lim = (uint32_t)owned.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (femu_fs_rpc_filter_field(fno, wt) != 0U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      femu_slice_t sub = femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf));
      pos = pl;
      seen++;
      if (fno == 1U) {
        /* `CompositeFilter { 1: Operator op (1=AND, 2=OR), 2: repeated Filter filters }` */
        uint64_t cop = 0ULL;
        size_t scnt = 0U;
        uint32_t sp = 0U, slim = (uint32_t)sub.len;
        while (sp < slim) {
          uint32_t sf = 0U, sn = 0U;
          uint8_t sw = 0U;
          if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &sf, &sw, &sn) != 0U) {
            return false;
          }
          sp = sn;
          uint32_t member = femu_fs_rpc_filter_member(sf, sw, false);
          if (member == 1U) {
            uint32_t vn = 0U;
            if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &cop, &vn) != 0U) {
              return false;
            }
            sp = vn;
          } else if (member == 2U) {
            uint32_t spf = 0U, spl = 0U;
            if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &spf, &spl) != 0U) {
              return false;
            }
            scnt++;
            sp = spl;
          } else {
            uint32_t ssn = 0U;
            if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)sub.ptr, slim, sw, sp, slim, &ssn) != 0U) {
              return false;
            }
            sp = ssn;
          }
        }
        if (cop != 1ULL && cop != 2ULL) return femu_svc_request_refuse(&s_fs_decode_detail, "Unsupported CompositeFilter operator.");
        out->kind = (cop == 1ULL) ? FEMU_FILTER_AND : FEMU_FILTER_OR;
        size_t slots = femu_fs_rpc_array_slots(scnt, SIZE_MAX / sizeof(femu_query_filter_t));
        if (!slots) return false;
        femu_query_filter_t *subs = (femu_query_filter_t *)femu_arena_alloc(arena, slots * sizeof(femu_query_filter_t));
        if (subs == NULL) return false;
        size_t si = 0U;
        sp = 0U;
        while (sp < slim) {
          uint32_t sf = 0U, sn = 0U;
          uint8_t sw = 0U;
          (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &sf, &sw, &sn);
          sp = sn;
          if (femu_fs_rpc_filter_member(sf, sw, false) == 2U) {
            uint32_t spf = 0U, spl = 0U;
            (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &spf, &spl);
            if (!pb_parse_filter_msg(
                    femu_slice_from_bytes(sub.ptr + spf, (size_t)(spl - spf)), arena, depth + 1U, &subs[si])) {
              return false;
            }
            si++;
            sp = spl;
          } else {
            uint32_t ssn = 0U;
            (void)FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)sub.ptr, slim, sw, sp, slim, &ssn);
            sp = ssn;
          }
        }
        out->subfilters = subs;
        out->sub_count = si;
      } else if (fno == 2U) {
        /* `FieldFilter { 1: FieldReference field, 2: Operator op, 3: Value value }` */
        out->kind = FEMU_FILTER_FIELD;
        bool has_val = false;
        femu_slice_t value_wire = {0};
        uint64_t fop = 0ULL;
        uint32_t sp = 0U, slim = (uint32_t)sub.len;
        while (sp < slim) {
          uint32_t sf = 0U, sn = 0U;
          uint8_t sw = 0U;
          if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &sf, &sw, &sn) != 0U) {
            return false;
          }
          sp = sn;
          uint32_t member = femu_fs_rpc_filter_member(sf, sw, true);
          if (member == 1U) {
            uint32_t spf = 0U, spl = 0U;
            if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &spf, &spl) != 0U ||
                !pb_decode_field_ref(
                    femu_slice_from_bytes(sub.ptr + spf, (size_t)(spl - spf)), arena, &out->field_path)) {
              return false;
            }
            sp = spl;
          } else if (member == 2U) {
            uint32_t vn = 0U;
            if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &fop, &vn) != 0U) {
              return false;
            }
            sp = vn;
          } else if (member == 3U) {
            uint32_t spf = 0U, spl = 0U;
            if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &spf, &spl) != 0U) return false;
            value_wire = femu_slice_from_bytes(sub.ptr + spf, (size_t)(spl - spf));
            has_val = true;
            sp = spl;
          } else {
            uint32_t ssn = 0U;
            if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)sub.ptr, slim, sw, sp, slim, &ssn) != 0U) {
              return false;
            }
            sp = ssn;
          }
        }
        uint32_t decision = femu_listen_filter_operator(out->field_path.len != 0U, fop, has_val);
        if (decision == FEMU_FILTER_NO_PATH) return femu_svc_request_refuse(&s_fs_decode_detail, FS_DECODE_EMPTY_PATH);
        if (decision == FEMU_FILTER_BAD_OPERATOR) return femu_svc_request_refuse(&s_fs_decode_detail, "Unknown FieldFilter operator.");
        if (decision == FEMU_FILTER_NO_VALUE) return femu_svc_request_refuse(&s_fs_decode_detail, "Cannot convert firestore.v1.Value with type unset.");
        if (fs_decode_pb_value(value_wire, arena, &out->value) != FEMU_CODEC_OK ||
            !fs_query_map_size_valid(out->field_path, &out->value, arena)) return false;
        out->fop = (femu_query_fop_t)fop;
      } else {
        /* `UnaryFilter { 1: Operator op (2..5), 2: FieldReference field }` */
        out->kind = FEMU_FILTER_UNARY;
        bool operand = false;
        uint64_t uop = 0ULL;
        uint32_t sp = 0U, slim = (uint32_t)sub.len;
        while (sp < slim) {
          uint32_t sf = 0U, sn = 0U;
          uint8_t sw = 0U;
          if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &sf, &sw, &sn) != 0U) {
            return false;
          }
          sp = sn;
          uint32_t member = femu_fs_rpc_filter_member(sf, sw, false);
          if (member == 1U) {
            uint32_t vn = 0U;
            if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &uop, &vn) != 0U) {
              return false;
            }
            sp = vn;
          } else if (member == 2U) {
            uint32_t spf = 0U, spl = 0U;
            if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)sub.ptr, slim, sp, slim, &spf, &spl) != 0U ||
                !pb_decode_field_ref(
                    femu_slice_from_bytes(sub.ptr + spf, (size_t)(spl - spf)), arena, &out->field_path)) {
              return false;
            }
            operand = true;
            sp = spl;
          } else {
            uint32_t ssn = 0U;
            if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)sub.ptr, slim, sw, sp, slim, &ssn) != 0U) {
              return false;
            }
            sp = ssn;
          }
        }
        uint32_t decision = femu_listen_unary_operator(operand, fs_field_path_is_valid(out->field_path), uop);
        if (decision == FEMU_FILTER_NO_OPERAND) return femu_svc_request_refuse(&s_fs_decode_detail, "Unsupported UnaryFilter operand type (non-FIELD).");
        if (decision == FEMU_FILTER_NO_PATH) return femu_svc_request_refuse(&s_fs_decode_detail, fs_field_path_refusal(arena, out->field_path));
        if (decision == FEMU_FILTER_BAD_OPERATOR) return femu_svc_request_refuse(&s_fs_decode_detail, "Unknown UnaryFilter operator.");
        out->uop = (femu_query_uop_t)uop;
      }
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  uint32_t issue = femu_fs_rpc_filter_issue(seen);
  if (issue == 1U) return femu_svc_request_refuse(&s_fs_decode_detail, "Unknown Filter type.");
  return issue == 0U;
}

static bool pb_parse_cursor_msg(femu_slice_t pb, femu_arena_t *arena, femu_query_cursor_t *out) {
  memset(out, 0, sizeof(*out));
  femu_slice_t owned = femu_svc_arena_dup(arena, pb);
  if (pb.len > 0U && owned.ptr == NULL) return false;
  size_t cnt = 0U;
  uint32_t pos = 0U, lim = (uint32_t)owned.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    uint32_t field = femu_fs_rpc_cursor_field(fno, wt);
    if (field == 1U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      cnt++;
      pos = pl;
    } else if (field == 2U) {
      uint64_t bv = 0ULL;
      uint32_t vn = 0U;
      if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &bv, &vn) != 0U) {
        return false;
      }
      out->before = (bv != 0ULL);
      pos = vn;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  size_t slots = femu_fs_rpc_array_slots(cnt, SIZE_MAX / sizeof(femu_value_t));
  if (!slots) return false;
  femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, slots * sizeof(femu_value_t));
  if (vs == NULL) return false;
  size_t idx = 0U;
  pos = 0U;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next);
    pos = next;
    uint32_t field = femu_fs_rpc_cursor_field(fno, wt);
    if (field == 1U) {
      uint32_t pf = 0U, pl = 0U;
      (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl);
      if (fs_decode_pb_value(
              femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf)), arena, &vs[idx]) !=
          FEMU_CODEC_OK) {
        return false;
      }
      idx++;
      pos = pl;
    } else {
      uint32_t sn = 0U;
      (void)FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn);
      pos = sn;
    }
  }
  out->present = true;
  out->values = vs;
  out->value_count = idx;
  return true;
}

static const char *pb_query_reason(const char *fallback) {
  uint32_t detail = femu_fs_query_detail(s_fs_map_detail != NULL, s_fs_decode_detail != NULL);
  if (detail == 1U) return s_fs_map_detail;
  return detail == 2U ? s_fs_decode_detail : fallback;
}

static bool pb_parse_structured_query_counted(femu_slice_t pb,
                                              femu_slice_t parent_rel,
                                              femu_arena_t *arena,
                                              femu_structured_query_t *out,
                                              size_t *selectors,
                                              bool listen) {
  memset(out, 0, sizeof(*out));
  if (parent_rel.len > 0U) {
    out->parent_doc = femu_svc_arena_dup(arena, parent_rel);
    if (out->parent_doc.ptr == NULL) return false;
  }
  femu_slice_t owned = femu_svc_arena_dup(arena, pb);
  if (pb.len > 0U && owned.ptr == NULL) return false;

  size_t ord_cnt = 0U;
  size_t from_cnt = 0U;
  uint32_t pos = 0U, lim = (uint32_t)owned.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    uint32_t field = femu_fs_rpc_query_field(fno, wt);
    /* Listen refuses the clause whatever it holds, but a broken query stays broken. */
    if (listen && field == 9U) out->find_nearest.present = true;
    if (field == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      from_cnt++;
      pos = pl;
    } else if (field == 4U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      ord_cnt++;
      pos = pl;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  if (selectors) *selectors = from_cnt;
  if (femu_fs_query_cardinality_error(false, from_cnt)) return femu_svc_request_refuse(&s_fs_decode_detail, "StructuredQuery.from cannot have more than one collection selector.");

  femu_query_order_t *ords = NULL;
  size_t ord_idx = 0U;
  if (ord_cnt > 0U) {
    size_t slots = femu_fs_rpc_array_slots(ord_cnt, SIZE_MAX / sizeof(femu_query_order_t));
    if (!slots) return false;
    ords = (femu_query_order_t *)femu_arena_alloc(arena, slots * sizeof(femu_query_order_t));
    if (ords == NULL) return false;
  }

  pos = 0U;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next);
    pos = next;
    uint32_t field = femu_fs_rpc_query_field(fno, wt);
    if (field == 1U) {
      /* `Projection select = 1` (`repeated FieldReference fields = 2`) */
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      pos = pl;
      out->select_present = true;
      size_t sc = 0U;
      uint32_t sp = pf;
      while (sp < pl) {
        uint32_t sf = 0U, sn = 0U;
        uint8_t sw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &sf, &sw, &sn) != 0U) {
          return false;
        }
        sp = sn;
        if (sf == 2U && sw == 2U) {
          uint32_t spf = 0U, spl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U) {
            return false;
          }
          sc++;
          sp = spl;
        } else {
          uint32_t ssn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, sw, sp, pl, &ssn) != 0U) {
            return false;
          }
          sp = ssn;
        }
      }
      if (sc > 0U) {
        size_t slots = femu_fs_rpc_array_slots(sc, SIZE_MAX / sizeof(femu_slice_t));
        if (!slots) return false;
        femu_slice_t *arr = (femu_slice_t *)femu_arena_alloc(arena, slots * sizeof(femu_slice_t));
        if (arr == NULL) return false;
        size_t sidx = 0U;
        sp = pf;
        while (sp < pl) {
          uint32_t sf = 0U, sn = 0U;
          uint8_t sw = 0U;
          if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &sf, &sw, &sn) != 0U) {
            return false;
          }
          sp = sn;
          if (sf == 2U && sw == 2U) {
            uint32_t spf = 0U, spl = 0U;
            femu_slice_t fp;
            if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U ||
                !pb_parse_field_ref_msg(femu_slice_from_bytes(owned.ptr + spf, (size_t)(spl - spf)), arena, &fp)) {
              return false;
            }
            arr[sidx++] = fp;
            sp = spl;
          } else {
            uint32_t ssn = 0U;
            if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, sw, sp, pl, &ssn) != 0U) {
              return false;
            }
            sp = ssn;
          }
        }
        out->select_mask.field_paths = arr;
        out->select_mask.count = sidx;
      }
    } else if (field == 2U) {
      /* `CollectionSelector { 2: string collection_id, 3: bool all_descendants }` */
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      pos = pl;
      uint32_t sp = pf;
      while (sp < pl) {
        uint32_t sf = 0U, sn = 0U;
        uint8_t sw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &sf, &sw, &sn) != 0U) {
          return false;
        }
        sp = sn;
        uint32_t selector = femu_fs_rpc_selector_field(sf, sw);
        if (selector == 2U) {
          uint32_t spf = 0U, spl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U) {
            return false;
          }
          out->collection_id = femu_slice_from_bytes(owned.ptr + spf, (size_t)(spl - spf));
          sp = spl;
        } else if (selector == 3U) {
          uint64_t ad = 0ULL;
          uint32_t vn = 0U;
          if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &ad, &vn) != 0U) {
            return false;
          }
          out->all_descendants = (ad != 0ULL);
          sp = vn;
        } else {
          uint32_t ssn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, sw, sp, pl, &ssn) != 0U) {
            return false;
          }
          sp = ssn;
        }
      }
    } else if (field == 3U) {
      uint32_t pf = 0U, pl = 0U;
      femu_query_filter_t *wf = (femu_query_filter_t *)femu_arena_alloc(arena, sizeof(femu_query_filter_t));
      if (wf == NULL ||
          FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U ||
          !pb_parse_filter_msg(femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf)), arena, 0U, wf)) {
        return false;
      }
      out->where = wf;
      pos = pl;
    } else if (field == 4U) {
      /* `Order { 1: FieldReference field, 2: Direction direction (1=ASC, 2=DESC) }` */
      uint32_t pf = 0U, pl = 0U;
      (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl);
      pos = pl;
      memset(&ords[ord_idx], 0, sizeof(ords[ord_idx]));
      uint64_t direction = 0U;
      uint32_t sp = pf;
      while (sp < pl) {
        uint32_t sf = 0U, sn = 0U;
        uint8_t sw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &sf, &sw, &sn) != 0U) {
          return false;
        }
        sp = sn;
        if (sf == 1U && sw == 2U) {
          uint32_t spf = 0U, spl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U ||
              !pb_decode_field_ref(
                  femu_slice_from_bytes(owned.ptr + spf, (size_t)(spl - spf)), arena, &ords[ord_idx].field_path)) {
            return false;
          }
          sp = spl;
        } else if (sf == 2U && sw == 0U) {
          uint32_t vn = 0U;
          if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &direction, &vn) != 0U) {
            return false;
          }
          sp = vn;
        } else {
          uint32_t ssn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, sw, sp, pl, &ssn) != 0U) {
            return false;
          }
          sp = ssn;
        }
      }
      {
        /* A repeated enum uses the final int32 value, as in the generated protobuf decoder. */
        int32_t value = (int32_t)femu_fs_pb_int32(direction);
        uint32_t order = femu_partition_grpc_order(value, ords[ord_idx].field_path.len != 0U);
        if (order == FEMU_PARTITION_BAD_DIRECTION)
          return femu_svc_request_refuse(&s_fs_decode_detail, fs_fmt(arena, "invalid query: unknown order direction %d", (int)value));
        if (order == FEMU_PARTITION_EMPTY_FIELD) return femu_svc_request_refuse(&s_fs_decode_detail, FS_DECODE_EMPTY_PATH);
        /* Finish this clause before decoding the direction of the next one. */
        if (!fs_field_path_is_valid(ords[ord_idx].field_path))
          return femu_svc_request_refuse(&s_fs_decode_detail, fs_field_path_refusal(arena, ords[ord_idx].field_path));
        ords[ord_idx].descending = order == FEMU_PARTITION_DESC;
      }
      ord_idx++;
    } else if (field == 5U) {
      uint32_t pf = 0U, pl = 0U;
      int32_t lim_v = 0;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U ||
          !pb_parse_int32_wrapper(femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf)), &lim_v)) {
        return false;
      }
      if (lim_v < 0) return femu_svc_request_refuse(&s_fs_decode_detail, "limit is negative");
      out->has_limit = true;
      out->limit = (uint32_t)lim_v;
      pos = pl;
    } else if (field == 6U) {
      uint64_t off_v = 0ULL;
      uint32_t vn = 0U;
      if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &off_v, &vn) != 0U) {
        return false;
      }
      int64_t offset = femu_fs_pb_int32(off_v);
      if (offset < 0) return femu_svc_request_refuse(&s_fs_decode_detail, "offset is negative");
      out->offset = (uint32_t)offset;
      pos = vn;
    } else if (field == 7U || field == 8U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U ||
          !pb_parse_cursor_msg(
              femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf)),
              arena,
              fno == 7U ? &out->start_at : &out->end_at)) {
        return false;
      }
      pos = pl;
    } else if (field == 9U) {
      /* `FindNearest { 1: FieldReference vector_field, 2: Value query_vector, 3: DistanceMeasure,
       *               4: Int32Value limit, 5: string distance_result_field, 6: DoubleValue distance_threshold }` */
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      pos = pl;
      out->find_nearest.present = true;
      bool has_qv = false, has_lim = false;
      uint32_t sp = pf;
      while (sp < pl) {
        uint32_t sf = 0U, sn = 0U;
        uint8_t sw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &sf, &sw, &sn) != 0U) {
          return false;
        }
        sp = sn;
        uint32_t member = femu_fs_rpc_nearest_field(sf, sw);
        if (member == 1U) {
          uint32_t spf = 0U, spl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U ||
              !pb_parse_field_ref_msg(
                  femu_slice_from_bytes(owned.ptr + spf, (size_t)(spl - spf)),
                  arena,
                  &out->find_nearest.vector_field)) {
            return false;
          }
          sp = spl;
        } else if (member == 2U) {
          uint32_t spf = 0U, spl = 0U;
          femu_value_t qv;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U ||
              fs_decode_pb_value(
                  femu_slice_from_bytes(owned.ptr + spf, (size_t)(spl - spf)), arena, &qv) !=
                  FEMU_CODEC_OK) return false;
          if (qv.kind != FEMU_VAL_VECTOR) return femu_svc_request_refuse(&s_fs_decode_detail, "Query Value must be of type vector.");
          out->find_nearest.query_dims = qv.u.vector_val.dims;
          out->find_nearest.query_dim_count = qv.u.vector_val.count;
          has_qv = true;
          sp = spl;
        } else if (member == 3U) {
          uint64_t dm = 0ULL;
          uint32_t vn = 0U;
          if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &dm, &vn) != 0U) return false;
          uint32_t measure = femu_fs_rpc_distance_measure(dm);
          if (!measure) return femu_svc_request_refuse(&s_fs_decode_detail, "Unknown Distance Measure.");
          out->find_nearest.measure = (femu_distance_measure_t)measure;
          sp = vn;
        } else if (member == 4U) {
          uint32_t spf = 0U, spl = 0U;
          int32_t fl = 0;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U ||
              !pb_parse_int32_wrapper(femu_slice_from_bytes(owned.ptr + spf, (size_t)(spl - spf)), &fl)) {
            return false;
          }
          if (!femu_find_nearest_valid_limit((int64_t)fl)) {
            return femu_svc_request_refuse(&s_fs_decode_detail, FS_DECODE_NEAREST_LIMIT);
          }
          out->find_nearest.limit = (uint32_t)fl;
          has_lim = true;
          sp = spl;
        } else if (member == 5U) {
          uint32_t spf = 0U, spl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U) {
            return false;
          }
          out->find_nearest.distance_result_field =
              femu_slice_from_bytes(owned.ptr + spf, (size_t)(spl - spf));
          sp = spl;
        } else if (member == 6U) {
          uint32_t spf = 0U, spl = 0U;
          double dth = 0.0;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U ||
              !pb_parse_double_wrapper(femu_slice_from_bytes(owned.ptr + spf, (size_t)(spl - spf)), &dth)) {
            return false;
          }
          out->find_nearest.has_distance_threshold = true;
          out->find_nearest.distance_threshold = dth;
          sp = spl;
        } else {
          uint32_t ssn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, sw, sp, pl, &ssn) != 0U) {
            return false;
          }
          sp = ssn;
        }
      }
      uint32_t issue = femu_fs_rpc_nearest_issue(out->find_nearest.vector_field.len, has_qv, out->find_nearest.measure, has_lim);
      if (issue == 1U) return femu_svc_request_refuse(&s_fs_decode_detail, FS_DECODE_EMPTY_PATH);
      if (issue == 2U) return femu_svc_request_refuse(&s_fs_decode_detail, "Cannot convert firestore.v1.Value with type unset.");
      if (issue == 3U) return femu_svc_request_refuse(&s_fs_decode_detail, "Unknown Distance Measure.");
      if (issue == 4U) return femu_svc_request_refuse(&s_fs_decode_detail, FS_DECODE_NEAREST_LIMIT);
      femu_slice_t name = out->find_nearest.distance_result_field;
      if (name.len && femu_firestore_validate_field_name(name, false) != FEMU_PATH_OK && !fs_field_path_is_valid(name))
        return femu_svc_request_refuse(&s_fs_decode_detail, memchr(name.ptr, 0, name.len)
                                    ? "The distanceResultField.property.name cannot contain a NUL character."
                                    : fs_fmt(arena, "The distanceResultField.property.name \"%.*s\" is reserved.", (int)name.len, name.ptr));
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  out->order_by = ords;
  out->order_count = ord_idx;
  return true;
}

static bool pb_parse_structured_query_msg(femu_slice_t pb, femu_slice_t parent_rel,
                                          femu_arena_t *arena, femu_structured_query_t *out) {
  return pb_parse_structured_query_counted(pb, parent_rel, arena, out, NULL, false);
}

static bool pb_parse_structured_agg_query_msg(femu_slice_t pb,
                                              femu_slice_t parent_rel,
                                              femu_arena_t *arena,
                                              femu_structured_query_t *out_sq,
                                              femu_aggregation_t out_aggs[5],
                                              size_t *out_agg_cnt) {
  memset(out_sq, 0, sizeof(*out_sq));
  if (parent_rel.len > 0U) {
    out_sq->parent_doc = femu_svc_arena_dup(arena, parent_rel);
    if (out_sq->parent_doc.ptr == NULL) return false;
  }
  *out_agg_cnt = 0U;
  femu_slice_t owned = femu_svc_arena_dup(arena, pb);
  if (pb.len > 0U && owned.ptr == NULL) return false;

  uint32_t pos = 0U, lim = (uint32_t)owned.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    uint32_t field = femu_fs_rpc_aggregation_field(fno, wt, *out_agg_cnt);
    if (field == 2U) return false;
    if (field == 1U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U ||
          !pb_parse_structured_query_msg(
              femu_slice_from_bytes(owned.ptr + pf, (size_t)(pl - pf)), parent_rel, arena, out_sq)) {
        return false;
      }
      pos = pl;
    } else if (field == 3U) {
      /* `Aggregation` (`1: Count { 1: Int64Value up_to }`, `2: Sum { 1: FieldReference field }`,
       *               `3: Avg { 1: FieldReference field }`, `7: string alias`) */
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      pos = pl;
      femu_aggregation_t *ag = &out_aggs[*out_agg_cnt];
      memset(ag, 0, sizeof(*ag));
      size_t ops = 0U;
      uint32_t sp = pf;
      while (sp < pl) {
        uint32_t sf = 0U, sn = 0U;
        uint8_t sw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &sf, &sw, &sn) != 0U) {
          return false;
        }
        sp = sn;
        uint32_t member = femu_fs_rpc_aggregation_member(sf, sw);
        if (member == 1U) {
          uint32_t cpf = 0U, cpl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &cpf, &cpl) != 0U) {
            return false;
          }
          sp = cpl;
          ag->op = FEMU_AGG_COUNT;
          ops++;
          uint32_t cp = cpf;
          while (cp < cpl) {
            uint32_t cf = 0U, cn = 0U;
            uint8_t cw = 0U;
            if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, cp, cpl, &cf, &cw, &cn) != 0U) {
              return false;
            }
            cp = cn;
            if (cf == 1U && cw == 2U) {
              uint32_t upf = 0U, upl = 0U;
              int64_t uv = 0LL;
              if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, cp, cpl, &upf, &upl) != 0U ||
                  !pb_parse_int64_wrapper(femu_slice_from_bytes(owned.ptr + upf, (size_t)(upl - upf)), &uv)) {
                return false;
              }
              if (uv < 0LL) return femu_svc_request_refuse(&s_fs_decode_detail, kFsCountNegative);
              ag->has_up_to = true;
              ag->up_to = uv;
              cp = upl;
            } else {
              uint32_t csn = 0U;
              if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, cw, cp, cpl, &csn) != 0U) {
                return false;
              }
              cp = csn;
            }
          }
        } else if (member == 2U || member == 3U) {
          uint32_t spf = 0U, spl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &spf, &spl) != 0U) {
            return false;
          }
          sp = spl;
          ag->op = (sf == 2U) ? FEMU_AGG_SUM : FEMU_AGG_AVG;
          ops++;
          uint32_t fp = spf;
          while (fp < spl) {
            uint32_t ff = 0U, fn = 0U;
            uint8_t fw = 0U;
            if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned.ptr, lim, fp, spl, &ff, &fw, &fn) != 0U) {
              return false;
            }
            fp = fn;
            if (ff == 1U && fw == 2U) {
              uint32_t rpf = 0U, rpl = 0U;
              if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, fp, spl, &rpf, &rpl) != 0U ||
                  !pb_parse_field_ref_msg(
                      femu_slice_from_bytes(owned.ptr + rpf, (size_t)(rpl - rpf)), arena, &ag->field_path)) {
                return false;
              }
              fp = rpl;
            } else {
              uint32_t fsn = 0U;
              if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, fw, fp, spl, &fsn) != 0U) {
                return false;
              }
              fp = fsn;
            }
          }
          if (ag->field_path.len == 0U) return false;
        } else if (member == 7U) {
          uint32_t apf = 0U, apl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned.ptr, lim, sp, pl, &apf, &apl) != 0U) {
            return false;
          }
          ag->alias = femu_slice_from_bytes(owned.ptr + apf, (size_t)(apl - apf));
          sp = apl;
        } else {
          uint32_t ssn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, sw, sp, pl, &ssn) != 0U) {
            return false;
          }
          sp = ssn;
        }
      }
      if (ops != 1) return false;
      (*out_agg_cnt)++;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  return !femu_fs_query_cardinality_error(true, *out_agg_cnt);
}

static femu_svc_err_t pb_resolve_read_consistency(femu_services_t *svc,
                                                  bool admin_bypass,
                                                  femu_slice_t proj,
                                                  femu_slice_t db,
                                                  bool has_tx,
                                                  femu_slice_t tx_tok,
                                                  bool has_new_tx,
                                                  const parsed_tx_opts_t *new_tx_opts,
                                                  bool has_read_time,
                                                  femu_timestamp_t read_ts_in,
                                                  femu_i128_t now,
                                                  femu_tx_entry_t **out_tx,
                                                  const femu_cow_btree_t **out_tree,
                                                  femu_i128_t *out_read_ns,
                                                  bool *out_minted_tx,
                                                  uint8_t out_new_tok[FEMU_TX_TOKEN_BYTES]) {
  *out_tx = NULL;
  *out_tree = svc->firestore_store;
  *out_read_ns = eff_firestore_now(svc, proj, db, now);
  *out_minted_tx = false;
  if (femu_fs_rest_selectors_conflict(has_tx, has_read_time, has_new_tx)) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  if (has_tx) {
    return tx_touch_for_read(svc, proj, db, tx_tok, now, out_tx, out_tree, out_read_ns);
  }
  if (has_new_tx) {
    femu_svc_err_t be = tx_begin(svc, admin_bypass,
                                 new_tx_opts->mode_read_only,
                                 proj,
                                 db,
                                 new_tx_opts->concurrency_mode,
                                 new_tx_opts->is_read_only,
                                 new_tx_opts->has_read_time,
                                 new_tx_opts->read_time_ns,
                                 new_tx_opts->retry_tok,
                                 now,
                                 out_new_tok);
    if (be != FEMU_SVC_OK) return be;
    *out_minted_tx = true;
    return tx_touch_for_read(svc,
                             proj,
                             db,
                             femu_slice_from_bytes(out_new_tok, FEMU_TX_TOKEN_BYTES),
                             now,
                             out_tx,
                             out_tree,
                             out_read_ns);
  }
  if (has_read_time) {
    return resolve_timestamp_read_time(svc, proj, db, read_ts_in, now, out_read_ns, out_tree);
  }
  return FEMU_SVC_OK;
}

bool femu_services_grpc_classify_bidi(femu_slice_t grpc_path,
                                      bool *out_is_listen,
                                      bool *out_is_write) {
  *out_is_listen = false;
  *out_is_write = false;
  static const uint8_t kListen[] = "/google.firestore.v1.Firestore/Listen";
  if (femu_fs_byte_key_matches(grpc_path.ptr, grpc_path.len, kListen, sizeof(kListen) - 1U)) {
    *out_is_listen = true;
    return true;
  }
  static const uint8_t kWrite[] = "/google.firestore.v1.Firestore/Write";
  if (femu_fs_byte_key_matches(grpc_path.ptr, grpc_path.len, kWrite, sizeof(kWrite) - 1U)) {
    *out_is_write = true;
    return true;
  }
  return false;
}

static bool grpc_stream_parent_ids(femu_slice_t project, femu_slice_t database, femu_arena_t *arena,
                                   uint32_t *status, const char **message);

/* The database decoder appends the documents root before checking the path. */
static void grpc_database_refusal(femu_arena_t *arena, femu_slice_t resource, const char *fallback,
                                  uint32_t *status, const char **message) {
  femu_slice_t project, database, relative;
  *status = FEMU_GRPC_INVALID_ARGUMENT;
  *message = fallback;
  if (!parse_parent_resource_name(resource, &project, &database, &relative) || relative.len ||
      !femu_fs_document_name_quotable(resource.len) || femu_svc_find(resource.ptr, 0U, resource.len, 0U) < resource.len) return;
  if (!grpc_stream_parent_ids(project, database, arena, status, message)) return;
  /* Valid project and database identifiers are ASCII, so bytes equal UTF-16 units. */
  *message = fs_fmt(arena, "Document name \"%.*s/documents\" lacks \"/\" at index %zu.",
                    (int)resource.len, (const char *)resource.ptr, resource.len + sizeof("/documents") - 1U);
  if (!*message) {
    *status = FEMU_GRPC_INTERNAL;
    *message = "Out of memory";
  }
}

/* --- gRPC ListCollectionIds, ListDocuments and BatchWrite: the REST operations of the same names
 * (reference `service.rs`), decoded from and encoded to protobuf --- */

#include "femu_fs_grpc_fields.h"
#include "femu_fs_grpc_policy.h"

_Static_assert(FEMU_GRPC_OK == 0U && FEMU_GRPC_INVALID_ARGUMENT == 3U && FEMU_GRPC_UNIMPLEMENTED == 12U &&
               FEMU_GRPC_INTERNAL == 13U, "The Firestore gRPC policy uses canonical status codes");

/* One field of a protobuf message: a length-delimited payload or a varint value. */
typedef struct {
  uint32_t number;
  uint8_t wire_type;
  femu_slice_t bytes;
  uint64_t varint;
} grpc_pb_field_t;

/* Reads the field at `*pos` and moves past it; false when the message does not decode. */
static bool grpc_pb_next_field(femu_slice_t msg, uint32_t *pos, grpc_pb_field_t *out) {
  uint8_t *p = (uint8_t *)(uintptr_t)msg.ptr;
  uint32_t lim = (uint32_t)msg.len;
  uint32_t next = 0U;
  memset(out, 0, sizeof(*out));
  if (femu_pb_tag_depth(p, lim, *pos, lim, FEMU_MAX_WIRE_RECURSION, &out->number, &out->wire_type, &next) != 0U) return false;
  uint32_t kind = femu_fs_grpc_payload_kind(out->wire_type);
  if (kind == FEMU_FS_GRPC_VARINT) {
    uint32_t after = 0U;
    if (FemuPbWire_pb_read_varint64(p, lim, next, lim, &out->varint, &after) != 0U) return false;
    *pos = after;
    return true;
  }
  if (kind == FEMU_FS_GRPC_BYTES) {
    uint32_t pf = 0U, pl = 0U;
    if (FemuPbWire_pb_read_len_delim(p, lim, next, lim, &pf, &pl) != 0U) return false;
    out->bytes = femu_slice_from_bytes(msg.ptr + pf, (size_t)(pl - pf));
    *pos = pl;
    return true;
  }
  uint32_t after = 0U;
  if (femu_pb_skip(p, lim, out->wire_type, next, lim, &after) != 0U) return false;
  *pos = after;
  return true;
}

#include "femu_pb_diag.h"
#include "femu_pb_schema.inc"

/* Keep the shared admin entry point. A wire failure precedes resource lookup and semantic validation. */
bool femu_grpc_invalid_string(femu_slice_t path, femu_slice_t pb, bool assertion, femu_arena_t *arena,
                              uint32_t *status, const char **message) {
  uint32_t method = assertion ? FEMU_FS_ASSERTION_GRPC(path) : 0U;
  if (assertion && !method) {
    *status = FEMU_GRPC_FAILED_PRECONDITION;
    *message = FEMU_FS_ASSERTION_ERROR;
    return true;
  }
  for (size_t i = 0; i < sizeof roots / sizeof roots[0]; ++i) {
    if (!femu_slice_eq(path, femu_slice_from_cstr(roots[i].rpc))) continue;
    femu_pb_diag diag;
    if (femu_pb_diagnose(fields, roots[i].root, pb.ptr, pb.len, &diag) == PB_OK) break;
    char text[8192];
    *message = femu_pb_render(&diag, text, sizeof text) ? fs_fmt(arena, "%s", text) : NULL;
    *status = femu_fs_grpc_decode_status(diag.cause == PB_DEPTH, *message != NULL);
    if (!*message) *message = "Out of memory";
    return true;
  }
  if (assertion) {
    uint32_t cursor = 0U;
    while (cursor < pb.len) {
      grpc_pb_field_t field;
      if (!grpc_pb_next_field(pb, &cursor, &field) || !femu_fs_assertion_field(method, field.number)) {
        *status = FEMU_GRPC_FAILED_PRECONDITION;
        *message = FEMU_FS_ASSERTION_ERROR;
        return true;
      }
    }
  }
  return false;
}

/* The pipeline hands off a frame after releasing scratch. Its encoders still need
 * the arena for nested values, independently of the output buffer's lifetime. */
#define sbuf_init(b, scratch_arena, cap) do { \
  sbuf_init((b), NULL, (cap)); \
  (b)->arena = (scratch_arena); \
  (b)->own_heap = true; \
} while (0)
/* Keep the pipeline pull implementation local to this include. Both protocols use
 * the same snapshot, cursor, completion and cancellation routines. */
#define femu_grpc_producer_next fs_pipeline_producer_next
#include "femu_pipeline_grpc.inc"
#undef femu_grpc_producer_next
#undef sbuf_init

/* Pipeline clears its borrowed input before handoff. This static marker has no
 * request lifetime and distinguishes query frames from pipeline messages. */
static const fs_pg_input_t kQueryProducer = {0};

static bool fs_grpc_query_rows(svc_buf_t *wire, const femu_fs_doc_t *docs, size_t count, femu_timestamp_t at,
                               const fs_explain_metrics_t *metrics, femu_arena_t *fallback, size_t *pulled) {
  femu_arena_t scratch;
  bool owned = count && femu_arena_init(&scratch, 4096U);
  femu_arena_t *storage = owned ? &scratch : fallback;
  bool ok = true;
  for (size_t i = 0U; ok && i < count; i++) {
    femu_slice_t doc;
    svc_buf_t row;
    sbuf_init(&row, storage, 128U);
    if (femu_fs_grpc_query_metrics(metrics != NULL, i + 1U, count)) fs_explain_put_pb(&row, 11U, metrics);
    ok = !row.oom && femu_fs_doc_to_pb(&docs[i], NULL, storage, &doc) &&
         sbuf_put_tag_len(&row, 1U, doc.len) && sbuf_put(&row, doc.ptr, doc.len) &&
         encode_pb_timestamp_msg(&row, 3U, at) && sbuf_put_grpc_frame(wire, row.buf, row.len);
    sbuf_free(&row);
    if (owned) femu_arena_reset_state(&scratch);
    /* Finish the current frame even when one document alone exceeds the pull budget. */
    if (ok && pulled) {
      *pulled = i + 1U;
      if (wire->len >= 256U * 1024U) break;
    }
  }
  if (owned) femu_arena_destroy(&scratch);
  return ok;
}

bool femu_grpc_producer_next(femu_grpc_producer_t *producer, uint8_t **frame, size_t *len, size_t *capacity) {
  if (producer->input != &kQueryProducer) return fs_pipeline_producer_next(producer, frame, len, capacity);
  *frame = NULL;
  *len = 0U;
  if (capacity) *capacity = 0U;
  if (femu_grpc_producer_done(producer)) return true;
  size_t end = (size_t)femu_fs_pull_end(producer->index, producer->count);
  svc_buf_t wire;
  sbuf_init(&wire, NULL, 256U);
  size_t pulled = 0U;
  if (!fs_grpc_query_rows(&wire, producer->docs + producer->index, end - producer->index, producer->at, NULL, &producer->arena, &pulled)) {
    sbuf_free(&wire);
    return false;
  }
  size_t cap = wire.cap;
  if (!sbuf_finish_heap(&wire, frame, len)) return false;
  if (capacity) *capacity = cap;
  producer->index += pulled;
  producer->emitted = true;
  return true;
}

/* Frames `msg` as the one message of a unary answer. */
static void grpc_reply(svc_buf_t *msg,
                       femu_arena_t *arena,
                       uint32_t *out_grpc_status,
                       const char **out_grpc_msg,
                       uint8_t **out_framed_heap,
                       size_t *out_framed_len) {
  svc_buf_t wire;
  (void)arena;
  sbuf_init(&wire, NULL, femu_fs_grpc_hint(msg->len, 16U, SIZE_MAX));
  if (msg->oom || !sbuf_put_grpc_frame(&wire, msg->buf, msg->len) ||
      !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
    sbuf_free(msg);
    sbuf_free(&wire);
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "Out of memory";
    return;
  }
  sbuf_free(msg);
  *out_grpc_status = FEMU_GRPC_OK;
  *out_grpc_msg = "";
}

/* `ListCollectionIds` (`1: parent, 2: page_size, 3: page_token, 4: read_time`). With a ruleset
 * loaded only the owner may call it, checked before the request is read (`service.rs`). */
static void grpc_list_collection_ids(femu_services_t *svc,
                                     femu_slice_t pb_req,
                                     bool admin_bypass,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint32_t *out_grpc_status,
                                     const char **out_grpc_msg,
                                     uint8_t **out_framed_heap,
                                     size_t *out_framed_len) {
  femu_slice_t parent = femu_slice_from_cstr("");
  femu_slice_t token = femu_slice_from_cstr("");
  int64_t requested = 0LL;
  bool has_rt = false;
  femu_timestamp_t rts = {0};
  uint32_t pos = 0U;
  while (pos < pb_req.len) {
    grpc_pb_field_t f;
    bool ok = grpc_pb_next_field(pb_req, &pos, &f);
    if (ok) ok = femu_fs_grpc_collection_ids_wire(f.number, f.wire_type);
    if (ok) {
      if (f.number == 1U) parent = f.bytes;
      if (f.number == 2U) requested = femu_fs_pb_int32(f.varint);
      if (f.number == 3U) token = f.bytes;
      if (f.number == 4U) ok = has_rt = pb_parse_timestamp(f.bytes, true, &rts);
    }
    if (!ok) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed ListCollectionIdsRequest";
      return;
    }
  }
  if (fs_owner_only_refuses_resource(svc, parent, admin_bypass)) {
    *out_grpc_status = svc_err_to_grpc_code(svc, FEMU_SVC_ERR_PERMISSION_DENIED, out_grpc_msg);
    return;
  }

  femu_slice_t proj, db, parent_rel;
  if (!parse_parent_resource_name(parent, &proj, &db, &parent_rel) || !femu_fs_database_id(db.ptr, db.len) ||
      !fs_parent_doc_is_valid(parent_rel)) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "Invalid parent";
    if (svc->profile.kind == FEMU_PROFILE_STRICT && femu_fs_query_cursor_collection(parent.ptr, parent.len)) {
      const femu_value_t reference = {.kind = FEMU_VAL_REFERENCE, .u.slice_val = parent};
      *out_grpc_msg = fs_cursor_document_refusal(&reference, arena);
    }
    if (parse_database_resource_name(parent, &proj, &db) && femu_fs_document_name_quotable(parent.len) && !memchr(parent.ptr, 0, parent.len)) {
      *out_grpc_msg = fs_fmt(arena, "invalid parent: %.*s", (int)parent.len, (const char *)parent.ptr);
      if (!*out_grpc_msg) {
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
      }
    }
    return;
  }
  size_t page_size = 0U;
  if (!femu_fs_page_size(requested, 0U, &page_size)) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "page_size must be greater than or equal to zero.";
    return;
  }
  femu_tx_entry_t *rtx = NULL;
  const femu_cow_btree_t *rtree = svc->firestore_store;
  femu_i128_t read_ns = now;
  bool unused_mint = false;
  uint8_t unused_tok[FEMU_TX_TOKEN_BYTES];
  femu_svc_err_t cerr = pb_resolve_read_consistency(svc, admin_bypass, proj, db, false, femu_slice_from_bytes(NULL, 0U), false, NULL,
                                                    has_rt, rts, now, &rtx, &rtree, &read_ns, &unused_mint, unused_tok);
  if (cerr != FEMU_SVC_OK) {
    *out_grpc_status = svc_err_to_grpc_code(svc, cerr, out_grpc_msg);
    return;
  }
  femu_slice_t after = femu_slice_from_cstr("");
  if (token.len > 0U && !fs_page_token_decode(token, fs_collection_ids_identity(svc, proj, db), arena, &after, NULL)) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = svc->profile.kind == FEMU_PROFILE_STRICT ? kFsTokenMalformed : "Invalid page token";
    return;
  }
  femu_slice_t *ids = NULL;
  size_t count = 0U;
  femu_slice_t next_token;
  femu_svc_err_t perr = fs_collection_ids_page(
      // tmt:ignore[comparison-boundary,integer-threshold] an empty after sorts before every id, and a one-byte token never decodes (refused above)
      svc, rtree, proj, db, parent_rel, page_size, token.len > 0U, after, arena, &ids, &count, &next_token);
  if (perr != FEMU_SVC_OK) {
    *out_grpc_status = svc_err_to_grpc_code(svc, perr, out_grpc_msg);
    return;
  }

  /* `ListCollectionIdsResponse { 1: repeated string collection_ids, 2: next_page_token }` */
  svc_buf_t msg;
  sbuf_init(&msg, arena, 64U);
  for (size_t i = 0U; i < count; i++) {
    (void)sbuf_put_tag_len(&msg, 1U, ids[i].len);
    (void)sbuf_put(&msg, ids[i].ptr, ids[i].len);
  }
  // tmt:ignore[integer-threshold] a page token is base64 of a hash and a name, never one character
  if (next_token.len > 0U) {
    (void)sbuf_put_tag_len(&msg, 2U, next_token.len);
    (void)sbuf_put(&msg, next_token.ptr, next_token.len);
  }
  grpc_reply(&msg, arena, out_grpc_status, out_grpc_msg, out_framed_heap, out_framed_len);
}

/* `PartitionQuery` (`1: parent, 2: structured_query, 3: partition_count, 4: page_token, 5: page_size,
 * 6: read_time`): the request is decoded, then only the owner may call it while a ruleset is loaded (`service.rs`
 * partition_query), then `local.rs` partition_query runs as for REST (`fs_partition_precheck`, the query, then
 * `fs_partition_page`). */
static void grpc_partition_query(femu_services_t *svc,
                                 femu_slice_t pb_req,
                                 bool admin_bypass,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 uint32_t *out_grpc_status,
                                 const char **out_grpc_msg,
                                 uint8_t **out_framed_heap,
                                 size_t *out_framed_len) {
  femu_slice_t parent = femu_slice_from_cstr("");
  femu_slice_t sq_pb = femu_slice_from_cstr("");
  fs_partition_req_t req;
  memset(&req, 0, sizeof(req));
  req.page_token = femu_slice_from_cstr("");
  req.read_time = femu_i128_from_sec_nanos(0, 0U);
  uint32_t pos = 0U;
  while (pos < pb_req.len) {
    grpc_pb_field_t f;
    bool ok = grpc_pb_next_field(pb_req, &pos, &f);
    if (ok) ok = femu_fs_grpc_partition_wire(f.number, f.wire_type);
    if (ok) {
      if (f.number == 1U) parent = f.bytes;
      if (f.number == 2U) {
        req.has_query = true;
        sq_pb = f.bytes;
      }
      if (f.number == 3U) req.count = (int64_t)f.varint;
      if (f.number == 4U) req.page_token = f.bytes;
      if (f.number == 5U) req.page_size = femu_fs_pb_int32(f.varint);
      if (f.number == 6U) {
        femu_timestamp_t ts = {0};
        ok = pb_parse_timestamp_msg(f.bytes, &ts);
        req.has_read_time = ok;
        req.read_time = femu_i128_from_sec_nanos(ts.seconds, ts.nanos);
      }
    }
    if (!ok) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed PartitionQueryRequest";
      return;
    }
  }
  if (fs_owner_only_refuses_resource(svc, parent, admin_bypass)) {
    *out_grpc_status = svc_err_to_grpc_code(svc, FEMU_SVC_ERR_PERMISSION_DENIED, out_grpc_msg);
    return;
  }
  femu_slice_t proj, db;
  if (!parse_parent_resource_name(parent, &proj, &db, &req.parent_rel)) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "Invalid parent";
    return;
  }
  const char *refusal = fs_partition_precheck(&req);
  if (refusal != NULL) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = refusal;
    return;
  }
  femu_structured_query_t sq;
  s_fs_map_detail = NULL;
  s_fs_decode_detail = NULL;
  size_t selectors = 0U;
  bool parsed = pb_parse_structured_query_counted(sq_pb, req.parent_rel, arena, &sq, &selectors, false);
  uint32_t scope = femu_partition_grpc_scope(selectors, sq.all_descendants);
  if (!parsed) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    uint32_t detail = femu_fs_grpc_partition_detail(scope == FEMU_PARTITION_MULTIPLE, s_fs_map_detail != NULL,
                                                    s_fs_decode_detail != NULL);
    if (detail == FEMU_FS_GRPC_MULTI_SELECTOR)
      *out_grpc_msg = "StructuredQuery.from cannot have more than one collection selector.";
    else if (detail == FEMU_FS_GRPC_MAP_ERROR) *out_grpc_msg = s_fs_map_detail;
    else if (detail == FEMU_FS_GRPC_DECODE_ERROR) *out_grpc_msg = s_fs_decode_detail;
    else *out_grpc_msg = "Invalid PartitionQueryRequest";
    return;
  }
  sq.all_descendants = scope == FEMU_PARTITION_DESCENDANTS;
  fs_partition_page_t page;
  femu_svc_err_t err = fs_partition_page(svc, proj, db, &req, &sq, now, arena, &page, &refusal);
  if (refusal != NULL) {
    *out_grpc_status = err == FEMU_SVC_ERR_UNIMPLEMENTED ? FEMU_GRPC_UNIMPLEMENTED : FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = refusal;
    return;
  }
  if (err != FEMU_SVC_OK) {
    *out_grpc_status = svc_err_to_grpc_code(svc, err, out_grpc_msg);
    return;
  }

  /* `PartitionQueryResponse { 1: repeated Cursor partitions, 2: next_page_token }`, each cursor
   * `{ 1: values [{ 5: reference_value }] }` with `before` false (left out). */
  svc_buf_t msg;
  sbuf_init(&msg, arena, 128U);
  for (size_t i = 0U; i < page.name_count; i++) {
    svc_buf_t value, cursor;
    sbuf_init(&value, arena, femu_fs_grpc_hint(page.names[i].len, 8U, SIZE_MAX));
    (void)sbuf_put_tag_len(&value, 5U, page.names[i].len);
    (void)sbuf_put(&value, page.names[i].ptr, page.names[i].len);
    sbuf_init(&cursor, arena, femu_fs_grpc_hint(page.names[i].len, 16U, SIZE_MAX));
    fs_pb_put_msg(&cursor, 1U, &value);
    fs_pb_put_msg(&msg, 1U, &cursor);
  }
  if (page.next_token_len > 0U) {
    (void)sbuf_put_tag_len(&msg, 2U, page.next_token_len);
    (void)sbuf_put(&msg, (const uint8_t *)page.next_token, page.next_token_len);
  }
  grpc_reply(&msg, arena, out_grpc_status, out_grpc_msg, out_framed_heap, out_framed_len);
}

/* `ListDocuments` (`1: parent, 2: collection_id, 3: page_size, 4: page_token, 6: order_by,
 * 7: mask, 8: transaction, 10: read_time, 12: show_missing`): a `list` query the rules judge. */
static void grpc_list_documents(femu_services_t *svc,
                                femu_slice_t pb_req,
                                const femu_cel_auth_t *auth,
                                bool admin_bypass,
                                femu_i128_t now,
                                femu_arena_t *arena,
                                uint32_t *out_grpc_status,
                                const char **out_grpc_msg,
                                uint8_t **out_framed_heap,
                                size_t *out_framed_len) {
  fs_list_documents_req_t lreq;
  memset(&lreq, 0, sizeof(lreq));
  lreq.grpc = true;
  lreq.order_by = femu_slice_from_cstr("");
  lreq.page_token = femu_slice_from_cstr("");
  femu_slice_t parent = femu_slice_from_cstr("");
  femu_slice_t col_id = femu_slice_from_cstr("");
  uint32_t pos = 0U;
  while (pos < pb_req.len) {
    grpc_pb_field_t f;
    bool ok = grpc_pb_next_field(pb_req, &pos, &f);
    if (ok) ok = femu_fs_grpc_documents_wire(f.number, f.wire_type);
    if (ok) {
      switch (f.number) {
        case 1U: parent = f.bytes; break;
        case 2U: col_id = f.bytes; break;
        case 3U: lreq.page_size = femu_fs_pb_int32(f.varint); break;
        case 4U: lreq.page_token = f.bytes; break;
        case 6U: lreq.order_by = f.bytes; break;
        case 7U: ok = pb_parse_mask_msg(f.bytes, arena, &lreq.mask); break;
        /* `transaction` and `read_time` are one oneof: the last one given stands. */
        case 8U:
          lreq.has_transaction = true;
          lreq.has_read_time = false;
          lreq.transaction = f.bytes;
          break;
        case 10U: {
          ok = pb_parse_timestamp(f.bytes, true, &lreq.grpc_read_time);
          lreq.has_transaction = false;
          lreq.has_read_time = true;
          break;
        }
        case 12U: lreq.show_missing = f.varint != 0U; break;
        default: break;
      }
    }
    if (!ok) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed ListDocumentsRequest";
      /* A mask path that does not parse: production's text under the strict profile. */
      for (size_t i = 0U; svc->profile.kind == FEMU_PROFILE_STRICT && i < lreq.mask.count; i++) {
        const char *why = fs_field_path_refusal(arena, lreq.mask.field_paths[i]);
        if (why != NULL) {
          *out_grpc_msg = why;
          break;
        }
      }
      return;
    }
  }
  femu_slice_t proj, db, parent_rel;
  if (!parse_parent_resource_name(parent, &proj, &db, &parent_rel) || !femu_fs_database_id(db.ptr, db.len)) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "Invalid parent";
    if (svc->profile.kind == FEMU_PROFILE_STRICT && femu_fs_query_cursor_collection(parent.ptr, parent.len)) {
      const femu_value_t reference = {.kind = FEMU_VAL_REFERENCE, .u.slice_val = parent};
      *out_grpc_msg = fs_cursor_document_refusal(&reference, arena);
    }
    return;
  }
  fs_list_documents_page_t page;
  femu_svc_err_t lerr =
      fs_list_documents(svc, proj, db, parent_rel, col_id, &lreq, auth, admin_bypass, now, arena, &page);
  if (lerr != FEMU_SVC_OK) {
    *out_grpc_status = svc_err_to_grpc_code(svc, lerr, out_grpc_msg);
    return;
  }

  /* `ListDocumentsResponse { 1: repeated Document documents, 2: next_page_token }`; a missing
   * document is its name alone. */
  svc_buf_t msg;
  sbuf_init(&msg, arena, 256U);
  for (size_t i = 0U; i < page.count; i++) {
    const fs_listed_doc_t *entry = &page.entries[i];
    if (entry->doc == NULL) {
      svc_buf_t name_only;
      sbuf_init(&name_only, arena, femu_fs_grpc_hint(entry->name.len, 8U, SIZE_MAX));
      (void)sbuf_put_tag_len(&name_only, 1U, entry->name.len);
      (void)sbuf_put(&name_only, entry->name.ptr, entry->name.len);
      if (name_only.oom || !sbuf_put_tag_len(&msg, 1U, name_only.len) ||
          !sbuf_put(&msg, name_only.buf, name_only.len)) {
        msg.oom = true;
      }
      sbuf_free(&name_only);
      continue;
    }
    femu_slice_t doc_pb;
    if (!femu_fs_doc_to_pb(entry->doc, lreq.mask.count > 0U ? &lreq.mask : NULL, arena, &doc_pb)) {
      msg.oom = true;
      break;
    }
    (void)sbuf_put_tag_len(&msg, 1U, doc_pb.len);
    (void)sbuf_put(&msg, doc_pb.ptr, doc_pb.len);
  }
  if (page.next_page_token.len > 0U) {
    (void)sbuf_put_tag_len(&msg, 2U, page.next_page_token.len);
    (void)sbuf_put(&msg, page.next_page_token.ptr, page.next_page_token.len);
  }
  grpc_reply(&msg, arena, out_grpc_status, out_grpc_msg, out_framed_heap, out_framed_len);
}

/* `BatchWrite` (`1: database, 2: repeated Write writes, 3: labels`): each write is its own commit
 * with its own status. With a ruleset loaded only the owner may call it, checked before the
 * writes are read (`service.rs`). */
static void grpc_batch_write(femu_services_t *svc,
                             femu_slice_t pb_req,
                             const femu_cel_auth_t *auth,
                             bool admin_bypass,
                             femu_i128_t now,
                             femu_arena_t *arena,
                             uint32_t *out_grpc_status,
                             const char **out_grpc_msg,
                             uint8_t **out_framed_heap,
                             size_t *out_framed_len) {
  femu_slice_t database = femu_slice_from_cstr("");
  size_t wcnt = 0U;
  uint32_t pos = 0U;
  while (pos < pb_req.len) {
    grpc_pb_field_t f;
    bool ok = grpc_pb_next_field(pb_req, &pos, &f);
    if (ok) ok = femu_fs_grpc_batch_write_wire(f.number, f.wire_type);
    if (!ok) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed BatchWriteRequest";
      return;
    }
    if (f.number == 1U) database = f.bytes;
    if (f.number == 2U) wcnt++;
  }
  if (fs_owner_only_refuses_resource(svc, database, admin_bypass)) {
    *out_grpc_status = svc_err_to_grpc_code(svc, FEMU_SVC_ERR_PERMISSION_DENIED, out_grpc_msg);
    return;
  }
  femu_slice_t proj, db;
  if (!parse_database_resource_name(database, &proj, &db) || !femu_fs_database_id(db.ptr, db.len)) {
    grpc_database_refusal(arena, database, "Invalid database name", out_grpc_status, out_grpc_msg);
    return;
  }
  fs_write_op_t *ops = NULL;
  if (wcnt > 0U) {
    size_t bytes = femu_fs_grpc_array_bytes(wcnt, sizeof(*ops), SIZE_MAX);
    ops = bytes ? (fs_write_op_t *)femu_arena_alloc(arena, bytes) : NULL;
    if (ops == NULL) {
      *out_grpc_status = svc_err_to_grpc_code(svc, FEMU_SVC_ERR_OOM, out_grpc_msg);
      return;
    }
  }
  size_t wi = 0U;
  pos = 0U;
  // tmt:ignore[comparison-boundary,comparison-margin] every write was counted in the first pass, so neither bound decides where the second one stops
  while (pos < pb_req.len && wi < wcnt) {
    grpc_pb_field_t f;
    (void)grpc_pb_next_field(pb_req, &pos, &f); /* decoded above */
    if (f.number != 2U) continue;
    if (!pb_parse_write_msg(f.bytes, arena, &ops[wi])) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = s_fs_map_detail ? s_fs_map_detail : "Malformed Write";
      return;
    }
    wi++;
  }
  femu_svc_err_t check_err = fs_batch_write_check(svc, proj, db, ops, wcnt, arena, false);
  if (check_err != FEMU_SVC_OK) {
    *out_grpc_status = svc_err_to_grpc_code(svc, check_err, out_grpc_msg);
    return;
  }

  /* `BatchWriteResponse { 1: repeated WriteResult write_results, 2: repeated Status status }` */
  svc_buf_t results;
  svc_buf_t statuses;
  sbuf_init(&results, arena, 128U);
  sbuf_init(&statuses, arena, 64U);
  femu_fs_charge_cache_t cache = {0};
  femu_fs_charge_cache_t *previous = femu_fs_charge_cache;
  femu_fs_charge_cache = &cache;
  fs_batch_write_apply(svc, proj, db, ops, wcnt, auth, admin_bypass, now, arena, true, &results, &statuses);
  femu_fs_charge_cache = previous;
  femu_arena_destroy(&cache.arena);
  // tmt:ignore[comparison-boundary,integer-threshold] appending nothing changes nothing, and a status is at least two bytes
  if (!statuses.oom && statuses.len > 0U) (void)sbuf_put(&results, statuses.buf, statuses.len);
  if (statuses.oom) results.oom = true;
  sbuf_free(&statuses);
  grpc_reply(&results, arena, out_grpc_status, out_grpc_msg, out_framed_heap, out_framed_len);
}

static const char kPipelineStandardEmulator[] = "pipelines require firestore.edition = enterprise (Enterprise Native)";
static const char kPipelineStandardStrict[] =
    "Pipeline Operations are only available for Firestore databases in Enterprise edition.\n\n"
    "Please switch to an Enterprise edition database to take advantage of such functionality.";

size_t femu_services_grpc_error_headers(const char *path, uint32_t status, const char *message, femu_http_header_t headers[2]) {
  /* Static google.rpc.Status trailers survive the transport's scratch-arena reset. */
  if (message == kDmlNonlinear && status == FEMU_GRPC_INVALID_ARGUMENT) {
    headers[0] = (femu_http_header_t){femu_slice_from_cstr("grpc-status-details-bin"), femu_slice_from_cstr(
        "CAMSpglUaGUgbm9uLXRyYW5zYWN0aW9uYWwgRE1MIG9wZXJhdGlvbiB3YXMgcmVqZWN0ZWQgYmVjYXVzZSBpdCB3YXMgaW1wb3NzaWJsZSB0byBn"
        "dWFyYW50ZWUgZG9jdW1lbnQtbGV2ZWwgYXRvbWljaXR5LgoKRmlyZXN0b3JlIGd1YXJhbnRlZXMgdGhhdCBhbGwgbm9uLXRyYW5zYWN0aW9uYWwg"
        "d3JpdGVzIHRvIGEgZG9jdW1lbnQgYXJlIGFwcGxpZWQgYXRvbWljYWxseSBieSByZXF1aXJpbmcgdGhhdCBhbGwgZmllbGQgdHJhbnNmb3JtcyAo"
        "ZS5nLiBhZGRfZmllbGRzKC4uLikpICYgZmlsdGVycyAoZS5nLiB3aGVyZSguLi4pKSByZWZlcmVuY2Ugb25seSBhIHNpbmdsZSBkb2N1bWVudCBh"
        "dCBhIHRpbWUuIEZvciBleGFtcGxlIHRoZSBmb2xsb3dpbmcgaXMgc3VwcG9ydGVkIG91dHNpZGUgb2YgYSB0cmFuc2FjdGlvbjoKCiAgY29sbGVj"
        "dGlvbl9ncm91cCgndXNlcnMnKQogICAgfCB3aGVyZSh4ID0gMSkKICAgIHwgd2hlcmUoeSAhPSAyKQogICAgfCBhZGRfZmllbGRzKGFkZCh6LCAx"
        "KSBhcyB6KQogICAgfCB1cGRhdGUoYWRkKGEsIDEpIGFzIGEpCgpFdmVuIHRob3VnaCB0aGVyZSBhcmUgbXVsdGlwbGUgZGlmZmVyZW50IGZpZWxk"
        "IHRyYW5zZm9ybWF0aW9ucyBhbmQgZmlsdGVycywgdGhleSBhbGwgY2FuIGJlIGFwcGxpZWQgdG8gYSBzaW5nbGUgZG9jdW1lbnQgYXQgb25lIHRp"
        "bWUuIENvbnZlcnNlbHksIERNTCBvcGVyYXRpb25zIHRoYXQgaGF2ZSBwcmVjb25kaXRpb25zIGFjcm9zcyBtdWx0aXBsZSBkb2N1bWVudHMgY2Fu"
        "bm90IGJlIHN1cHBvcnRlZCBvdXRzaWRlIG9mIGEgdHJhbnNhY3Rpb24gd2hpbGUgZW5zdXJpbmcgdGhpcyBkb2N1bWVudC1sZXZlbCBhdG9taWNp"
        "dHkuIFRoZSBtb3N0IGNvbW1vbiB3YXkgdGhpcyBoYXBwZW5zIGlzIHdoZW4gYXR0ZW1wdGluZyB0byBwZXJmb3JtIGFuIGFnZ3JlZ2F0aW9uLCB1"
        "bm5lc3QsIHVuaW9uLCBzZWFyY2gsIG9yIHN1YnF1ZXJ5IGFzIHBhcnQgb2YgdGhlIG5vbi10cmFuc2FjdGlvbmFsIERNTCBvcGVyYXRpb24uCgpU"
        "byB3b3JrIGFyb3VuZCB0aGlzLCBlaXRoZXIgcmVmYWN0b3IgdGhlIERNTCBvcGVyYXRpb24gdG8gbm90IHJlcXVpcmUgdGhlc2Ugc3RhZ2VzLCBw"
        "ZXJmb3JtIHRoZSBlbnRpcmUgRE1MIG9wZXJhdGlvbiB3aXRoaW4gYSB0cmFuc2FjdGlvbiwgb3IgdXNlIHRoZSAnYXRvbWljJyBzZXR0aW5nIHBy"
        "b3ZpZGVkIGJ5IHRoZSBTREtzLhpuCih0eXBlLmdvb2dsZWFwaXMuY29tL2dvb2dsZS5ycGMuRXJyb3JJbmZvEkIKJk5PTl9UUkFOU0FDVElPTkFM"
        "X0RNTF9OT1RfTElORUFSSVpBQkxFEhhmaXJlc3RvcmUuZ29vZ2xlYXBpcy5jb20")};
    return 1U;
  }
  if (message == kReadAfterWrite && status == FEMU_GRPC_FAILED_PRECONDITION) {
    headers[0] = (femu_http_header_t){femu_slice_from_cstr("grpc-status-details-bin"), femu_slice_from_cstr(
        "CAkSQ0Nhbm5vdCBoYXZlIHJlYWRzIGFmdGVyIHRoZSBmaXJzdCB3cml0ZSBpbiBhIEZpcmVzdG9yZSB0cmFuc2FjdGlvbi4aZQoodHlwZS5nb29n"
        "bGVhcGlzLmNvbS9nb29nbGUucnBjLkVycm9ySW5mbxI5Ch1SRUFEU19BRlRFUl9XUklURV9OT1RfQUxMT1dFRBIYZmlyZXN0b3JlLmdvb2dsZWFw"
        "aXMuY29t")};
    return 1U;
  }
  bool cosine = message == kCosineZero;
  bool standard = message == kPipelineStandardEmulator;
  bool strict = message == kPipelineStandardStrict;
  bool pipeline = !cosine && !standard && !strict && !strcmp(path, "/google.firestore.v1.Firestore/ExecutePipeline");
  uint32_t action = femu_fs_grpc_headers(cosine, standard, strict, pipeline, status);
  if (action == FEMU_FS_GRPC_COSINE_DETAILS) {
    /* google.rpc.Status(FAILED_PRECONDITION) with firestore.googleapis.com ErrorInfo. */
    headers[0] = (femu_http_header_t){femu_slice_from_cstr("grpc-status-details-bin"),
        femu_slice_from_cstr("CAkSSUNhbm5vdCBjb21wdXRlIGNvc2luZSBkaXN0YW5jZSBhZ2FpbnN0IGEgdmVjdG9yIHdpdGggYSBtYWduaXR1ZGUgb2YgemVyby4aZgoodHlwZS5nb29nbGVhcGlzLmNvbS9nb29nbGUucnBjLkVycm9ySW5mbxI6Ch5DT1NJTkVfRElTVEFOQ0VfT05fWkVST19WRUNUT1ISGGZpcmVzdG9yZS5nb29nbGVhcGlzLmNvbQ")};
    return 1U;
  }
  if (action == FEMU_FS_GRPC_BAD_PIPE || action == FEMU_FS_GRPC_UNSUPPORTED_STAGE) {
    const char *code = action == FEMU_FS_GRPC_BAD_PIPE ? "FS_PIPE_INVALID" : "FS_PIPE_UNSUPPORTED_STAGE";
    headers[0] = (femu_http_header_t){femu_slice_from_cstr("fireemu-code"), femu_slice_from_cstr(code)};
    return 1U;
  }
  if (action == 0U) return 0U;
  headers[0] = (femu_http_header_t){femu_slice_from_cstr("fireemu-code"), femu_slice_from_cstr("FS_PIPE_EDITION")};
  if (action == FEMU_FS_GRPC_EDITION) return 1U;
  /* Unpadded Base64 of the production google.rpc.Status with a PIPELINE_REQUIRES_ENTERPRISE_EDITION ErrorInfo
   * and the Firestore database editions Help link. The public differential fixture compares its decoded bytes. */
  headers[1] = (femu_http_header_t){
      femu_slice_from_cstr("grpc-status-details-bin"),
      femu_slice_from_cstr(
          "CAkSrwFQaXBlbGluZSBPcGVyYXRpb25zIGFyZSBvbmx5IGF2YWlsYWJsZSBmb3IgRmlyZXN0b3JlIGRhdGFiYXNl"
          "cyBpbiBFbnRlcnByaXNlIGVkaXRpb24uCgpQbGVhc2Ugc3dpdGNoIHRvIGFuIEVudGVycHJpc2UgZWRpdGlvbiBk"
          "YXRhYmFzZSB0byB0YWtlIGFkdmFudGFnZSBvZiBzdWNoIGZ1bmN0aW9uYWxpdHkuGmwKKHR5cGUuZ29vZ2xlYXBp"
          "cy5jb20vZ29vZ2xlLnJwYy5FcnJvckluZm8SQAokUElQRUxJTkVfUkVRVUlSRVNfRU5URVJQUklTRV9FRElUSU9O"
          "EhhmaXJlc3RvcmUuZ29vZ2xlYXBpcy5jb20aiQEKI3R5cGUuZ29vZ2xlYXBpcy5jb20vZ29vZ2xlLnJwYy5IZWxw"
          "EmIKYAosTGVhcm4gbW9yZSBhYm91dCBGaXJlc3RvcmUgZGF0YWJhc2UgZWRpdGlvbnMSMGh0dHBzOi8vY2xvdWQu"
          "Z29vZ2xlLmNvbS9maXJlc3RvcmUvZG9jcy9lZGl0aW9ucw")};
  return 2U;
}

bool femu_services_grpc_admit_appcheck(femu_services_t *svc, femu_grpc_appcheck_context_t *context,
                                      femu_slice_t auth_header, femu_slice_t project, femu_i128_t now,
                                      femu_arena_t *arena, uint32_t *status, const char **message) {
  if (!context) return true;
  bool operation = context->operation != NULL;
  if (!femu_fs_grpc_needs_check(operation, operation && context->decided)) return true;
  /* Two field instances classify as malformed regardless of their bytes. */
  femu_slice_t values[2] = {femu_slice_from_bytes(context->value, context->value_len), {0}};
  bool owner = femu_slice_eq(auth_header, femu_slice_from_cstr("Bearer owner"));
  bool allowed = femu_appcheck_gate_firestore_grpc_with_reason(svc->appcheck, project, owner, context->operation,
      values, context->value_count, now, arena, status, message, &context->denial_reason);
  free(context->value);
  context->value = NULL;
  context->value_len = 0U;
  context->decided = allowed;
  return allowed;
}

/* Stream admission follows database_parent: ill-formed IDs fail while resolving the
 * opening request, before an App Check observation or any user credential check. */
static bool grpc_stream_parent_ids(femu_slice_t project, femu_slice_t database, femu_arena_t *arena,
                                   uint32_t *status, const char **message) {
  if (!femu_fs_lowercase_id(project.ptr, project.len)) {
    *status = FEMU_GRPC_INVALID_ARGUMENT;
    if (project.len > 63U) {
      *message = fs_fmt(arena, "invalid parent: identifier is %zu UTF-8 bytes, maximum is 63", project.len);
    } else {
      *message = "invalid parent: identifier starts or ends with '-'";
      size_t i = project.len ? femu_fs_grpc_bad_id_byte(project.ptr, project.len) : 0U;
      if (i < project.len) *message = fs_fmt(arena, "invalid parent: invalid character at byte offset %zu", i);
    }
  } else if (!femu_fs_database_id(database.ptr, database.len)) {
    *status = FEMU_GRPC_NOT_FOUND;
    *message = fs_unknown_database_text(arena, project, database);
  } else {
    return true;
  }
  if (!*message) {
    *status = FEMU_GRPC_INTERNAL;
    *message = "Out of memory";
  }
  return false;
}

/* A singular protobuf resource takes the last supplied value. Repeated message fields merge:
 * an UpdateDocument fragment that omits the name preserves the earlier fragment's name. */
static femu_slice_t grpc_request_resource(femu_slice_t operation, femu_slice_t message) {
  femu_slice_t resource = femu_slice_from_bytes(NULL, 0U);
  bool nested = femu_slice_eq(operation, femu_slice_from_cstr("UpdateDocument"));
  uint32_t pos = 0U;
  grpc_pb_field_t field;
  while (pos < message.len && grpc_pb_next_field(message, &pos, &field)) {
    uint32_t action = femu_fs_grpc_resource_action(field.number, field.wire_type, nested);
    if (action == 0U) continue;
    if (action == FEMU_FS_GRPC_SET_RESOURCE) {
      resource = field.bytes;
      continue;
    }
    uint32_t inner = 0U;
    grpc_pb_field_t member;
    while (inner < field.bytes.len && grpc_pb_next_field(field.bytes, &inner, &member)) {
      if (femu_fs_grpc_resource_action(member.number, member.wire_type, false) == FEMU_FS_GRPC_SET_RESOURCE)
        resource = member.bytes;
    }
  }
  return resource;
}

femu_slice_t femu_firestore_grpc_appcheck_project(const char *operation, femu_slice_t message) {
  return fs_resource_project(grpc_request_resource(femu_slice_from_cstr(operation), message));
}

/* Borrow only until the synchronous encoder finishes. A nested mask, legacy row or
 * noncanonical payload still goes through the ordinary decoder and projection. */
static bool fs_grpc_load_read(const femu_cow_btree_t *tree, femu_slice_t name, const femu_fs_mask_t *mask, bool raw_allowed,
                              femu_arena_t *arena, bool *exists, femu_fs_doc_t *doc) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (s_fs_query_reference) raw_allowed = false;
#endif
  if (!raw_allowed) return load_stored_doc(tree, name, arena, exists, doc);
  for (size_t i = 0U; i < mask->count; i++) {
    femu_slice_t path = mask->field_paths[i];
    if (!path.len || memchr(path.ptr, '.', path.len) || memchr(path.ptr, '`', path.len))
      return load_stored_doc(tree, name, arena, exists, doc);
  }
  femu_slice_t raw;
  *exists = femu_btree_get(tree, name, &raw);
  if (!*exists) return true;
  if (femu_svc_document_format(raw.ptr, raw.len) != 2U ||
      !fs_raw_row(femu_slice_from_bytes(raw.ptr + 28U, raw.len - 28U), true,
                  mask->count ? mask->field_paths : NULL, mask->count, arena, &doc->fields_map))
    return decode_stored_doc_bytes_ex(name, raw, arena, doc, NULL);
  doc->name = name;
  femu_svc_read_stamp(raw.ptr, 4U, (uint8_t *)&doc->create_time.seconds, (uint8_t *)&doc->create_time.nanos);
  femu_svc_read_stamp(raw.ptr, 16U, (uint8_t *)&doc->update_time.seconds, (uint8_t *)&doc->update_time.nanos);
  return true;
}

/* Match fs_batch_get_order: sorted unique hits followed by sorted unique misses. */
static bool fs_grpc_batch_read(const femu_cow_btree_t *tree, femu_slice_t *names, size_t *count,
                               const femu_fs_mask_t *mask, bool raw, femu_arena_t *arena,
                               femu_fs_doc_t **docs, size_t *found) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (s_fs_query_reference) raw = false;
#endif
  if (!raw || !*count) return fs_batch_get_order(tree, names, count, arena, docs, found);
  qsort(names, *count, sizeof(*names), fs_slice_qsort_cmp);
  size_t unique = 1U;
  for (size_t i = 1U; i < *count; i++) {
    if (!femu_slice_eq(names[unique - 1U], names[i])) names[unique++] = names[i];
  }
  *count = unique;
  if (unique > SIZE_MAX / sizeof(**docs)) return false;
  *docs = femu_arena_alloc(arena, unique * sizeof(**docs));
  femu_slice_t *missing = femu_arena_alloc(arena, unique * sizeof(*missing));
  if (!*docs || !missing) return false;
  *found = 0U;
  for (size_t i = 0U; i < unique; i++) {
    bool exists;
    if (!fs_grpc_load_read(tree, names[i], mask, raw, arena, &exists, &(*docs)[*found])) return false;
    size_t dest = femu_fs_partition_step(i, *found, unique, exists, found);
    if (dest == unique) return false;
    if (exists) names[dest] = names[i];
    else missing[dest] = names[i];
  }
  if (*found < unique) memcpy(names + *found, missing, (unique - *found) * sizeof(*missing));
  return true;
}

bool femu_services_dispatch_grpc_streaming(femu_services_t *svc,
                                        femu_slice_t grpc_path,
                                        femu_slice_t auth_header,
                                        femu_slice_t pb_req,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        uint32_t *out_grpc_status,
                                        const char **out_grpc_msg,
                                        uint8_t **out_framed_heap,
                                        size_t *out_framed_len,
                                        bool *out_mutated,
                                        femu_grpc_producer_t **out_producer) {
  *out_producer = NULL;
  *out_framed_heap = NULL;
  *out_framed_len = 0U;
  bool ignored_mutation;
  if (!out_mutated) out_mutated = &ignored_mutation;
  *out_mutated = false;
  fs_note_request_time(&svc->has_fs_created_ns, &svc->fs_created_ns, now);

  static const char kPfx[] = "/google.firestore.v1.Firestore/";
  size_t pfx_len = sizeof(kPfx) - 1U;
  if (grpc_path.len <= pfx_len || memcmp(grpc_path.ptr, kPfx, pfx_len) != 0) {
    return false;
  }
  femu_slice_t rpc = femu_slice_from_bytes(grpc_path.ptr + pfx_len, grpc_path.len - pfx_len);
  uint64_t prev_mut = svc->mutation_seq;
  svc->fs_err_detail = NULL;
  s_fs_map_detail = NULL;
  s_fs_decode_detail = NULL;

  femu_cel_auth_t auth;
  bool admin_bypass = false;
  femu_svc_err_t auth_err = FEMU_SVC_OK;
  if (femu_grpc_invalid_string(grpc_path, pb_req, svc->assertion_firestore, arena, out_grpc_status, out_grpc_msg)) {
    FEMU_TRIAGE_COUNT_IF(svc, assertion_port_write, svc->assertion_firestore && *out_grpc_status == FEMU_GRPC_FAILED_PRECONDITION);
    if (*out_grpc_status == FEMU_GRPC_INVALID_ARGUMENT && svc->profile.kind == FEMU_PROFILE_STRICT &&
        femu_slice_eq(rpc, femu_slice_from_cstr("ExecutePipeline")))
      *out_grpc_msg = "Request contains an invalid argument.";
    return true;
  }
  femu_slice_t resource = grpc_request_resource(rpc, pb_req);
  if (!fs_extract_bearer(svc, auth_header, fs_resource_project(resource), now, arena, &auth, &admin_bypass,
                         &auth_err, false, NULL)) {
    *out_grpc_status = svc_err_to_grpc_code(svc, auth_err, out_grpc_msg);
    return true;
  }
  if (fs_grpc_fault(svc, fs_resource_project(resource), fs_fault_operation(rpc), false, &now, out_grpc_status, out_grpc_msg))
    return true;
  /* The Standard pipeline refusal precedes opening the requested database. */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("ExecutePipeline"))) {
    if (!svc->profile.firestore_enterprise && fs_owner_only_refuses_resource(svc, resource, admin_bypass)) {
      *out_grpc_status = svc_err_to_grpc_code(svc, FEMU_SVC_ERR_PERMISSION_DENIED, out_grpc_msg);
      return true;
    }
    if (!svc->profile.firestore_enterprise) {
      fs_edition_note(svc);
      *out_grpc_status = FEMU_GRPC_FAILED_PRECONDITION;
      *out_grpc_msg = svc->profile.kind == FEMU_PROFILE_STRICT ? kPipelineStandardStrict : kPipelineStandardEmulator;
      return true;
    }
    /* Pipeline validation precedes database admission, even for a missing database. */
    grpc_execute_pipeline(svc, pb_req, &auth, admin_bypass, now, arena, out_grpc_status, out_grpc_msg,
                          out_producer);
    *out_mutated = svc->mutation_seq != prev_mut;
    return true;
  }

  {
    /* The database every method names in its field 1 (`UpdateDocument`: its document's name) must exist. */
    femu_slice_t rproj, rdb;
    /* Under the emulator profile every method keeps its own reading of a malformed name. */
    if (fs_resource_database(resource, &rproj, &rdb)) {
      bool live = false;
      femu_svc_err_t admit = svc->profile.kind == FEMU_PROFILE_STRICT ? fs_admit_database(svc, rproj, rdb, arena)
                                                                      : fs_admin_refusal(svc, rproj, rdb, arena, &live);
      if (admit != FEMU_SVC_OK) {
        *out_grpc_status = svc_err_to_grpc_code(svc, admit, out_grpc_msg);
        return true;
      }
    }
  }

  /* 1. `GetDocument` (`1: name`, `2: mask`, `3: transaction`, `5: read_time`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("GetDocument"))) {
    femu_slice_t doc_name = femu_slice_from_bytes(NULL, 0U);
    femu_fs_mask_t mask = {NULL, 0U};
    bool has_tx = false, has_rt = false;
    femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
    femu_timestamp_t rts = {0};

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      uint8_t tag_error = femu_pb_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next);
      if (tag_error != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed GetDocumentRequest";
        return true;
      }
      pos = next;
      if (femu_fs_grpc_get_field(fno, wt)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
        if (fno == 1U) doc_name = sl;
        else if (fno == 2U && !pb_parse_mask_msg(sl, arena, &mask)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed mask";
          return true;
        } else if (fno == 3U) {
          has_tx = true;
          tx_tok = sl;
        } else if (fno == 5U) {
          if (!pb_parse_timestamp(sl, true, &rts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed read_time";
            return true;
          }
          has_rt = true;
        }
      } else {
        uint32_t sn = 0U;
        if (femu_pb_skip((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }

    femu_doc_path_view_t dvw;
    if (fs_parse_doc_name(arena, doc_name, &dvw) != FEMU_PATH_OK) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      const char *detail = fs_doc_name_refusal(arena, doc_name, true);
      *out_grpc_msg = detail ? detail : fs_err_text(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid document path");
      return true;
    }
    femu_tx_entry_t *rtx = NULL;
    const femu_cow_btree_t *rtree = svc->firestore_store;
    femu_i128_t read_ns = now;
    bool unused_mint = false;
    uint8_t unused_tok[FEMU_TX_TOKEN_BYTES];
    femu_svc_err_t cerr = pb_resolve_read_consistency(svc, admin_bypass,
                                                      dvw.project_id,
                                                      dvw.database_id,
                                                      has_tx,
                                                      tx_tok,
                                                      false,
                                                      NULL,
                                                      has_rt,
                                                      rts,
                                                      now,
                                                      &rtx,
                                                      &rtree,
                                                      &read_ns,
                                                      &unused_mint,
                                                      unused_tok);
    if (cerr != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, cerr, out_grpc_msg);
      return true;
    }
    bool exists = false;
    femu_fs_doc_t doc;
    bool raw = femu_fs_read_raw(admin_bypass, !admin_bypass &&
        femu_services_firestore_ruleset(svc, dvw.project_id, dvw.database_id) != NULL,
        femu_fs_default_budget(arena->max_total_bytes, FEMU_ARENA_MAX_TOTAL_BYTES, SIZE_MAX - 16U));
    if (!fs_grpc_load_read(rtree, doc_name, &mask, raw, arena, &exists, &doc)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    femu_svc_err_t rerr = check_firestore_rules_query(svc,
                                                   &dvw,
                                                   FEMU_CEL_METHOD_GET,
                                                   &auth,
                                                   admin_bypass,
                                                   now,
                                                   exists ? &doc.fields_map : NULL,
                                                   false,
                                                   NULL,
                                                   false,
                                                   0LL,
                                                   false,
                                                   0LL,
                                                   rtree,
                                                   NULL,
                                                   FEMU_CEL_DOC_READS_SINGLE,
                                                   NULL,
                                                   false, NULL, NULL,
                                                   arena);
    if (rerr != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, rerr, out_grpc_msg);
      return true;
    }
    if (rtx != NULL && !tx_record_doc_read(rtx, doc_name)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    if (!exists) {
      *out_grpc_status = FEMU_GRPC_NOT_FOUND;
      *out_grpc_msg = fs_doc_not_found_msg(arena, doc_name);
      return true;
    }
    femu_slice_t pb_doc;
    svc_buf_t wire;
    sbuf_init(&wire, NULL, 256U);
    if (!femu_fs_doc_to_pb(&doc, mask.count && doc.fields_map.kind != FEMU_VAL_BYTES ? &mask : NULL, arena, &pb_doc) ||
        !sbuf_put_grpc_frame(&wire, pb_doc.ptr, pb_doc.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Failed to encode Document";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 2. `CreateDocument` (`1: parent`, `2: collection_id`, `3: document_id`, `4: document`, `5: mask`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("CreateDocument"))) {
    femu_slice_t parent = femu_slice_from_cstr("");
    femu_slice_t col_id = femu_slice_from_cstr("");
    femu_slice_t doc_id = femu_slice_from_cstr("");
    femu_slice_t doc_pb = femu_slice_from_cstr("");
    femu_fs_mask_t mask = {NULL, 0U};

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed CreateDocumentRequest";
        return true;
      }
      pos = next;
      if (femu_fs_grpc_range_field(fno, wt, 5U)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed length";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        if (fno == 1U) parent = sl;
        else if (fno == 2U) col_id = sl;
        else if (fno == 3U) doc_id = sl;
        else if (fno == 4U) doc_pb = sl;
        else if (!pb_parse_mask_msg(sl, arena, &mask)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed mask";
          return true;
        }
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed payload";
          return true;
        }
        pos = sn;
      }
    }

    if (doc_id.len == 0U) {
      char auto_id[FEMU_FS_AUTO_ID_LEN];
      if (!fs_generate_auto_id(auto_id)) {
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Random source unavailable";
        return true;
      }
      doc_id = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)auto_id, sizeof(auto_id)));
    }
    svc_buf_t dn;
    sbuf_init(&dn, arena, femu_fs_grpc_name_size(parent.len, col_id.len, doc_id.len, 4U, SIZE_MAX));
    (void)sbuf_put(&dn, parent.ptr, parent.len);
    (void)sbuf_put_byte(&dn, '/');
    (void)sbuf_put(&dn, col_id.ptr, col_id.len);
    (void)sbuf_put_byte(&dn, '/');
    (void)sbuf_put(&dn, doc_id.ptr, doc_id.len);
    femu_slice_t doc_name;
    if (!sbuf_finish_arena(&dn, &doc_name)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }

    femu_slice_t ignored_name;
    femu_value_t fields;
    if (!femu_fs_pb_to_doc_fields(doc_pb, arena, &ignored_name, &fields)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = s_fs_map_detail ? s_fs_map_detail : "Malformed Document";
      return true;
    }
    femu_fs_doc_t created;
    femu_svc_err_t err = femu_fs_create_doc(
        svc, doc_name, &fields, &auth, admin_bypass, now, arena, &created);
    if (err != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, err, out_grpc_msg);
      if (err == FEMU_SVC_ERR_INVALID_ARGUMENT && !col_id.len) *out_grpc_msg = "identifier is empty";
      return true;
    }
    femu_slice_t pb_doc;
    svc_buf_t wire;
    sbuf_init(&wire, NULL, 256U);
    if (!femu_fs_doc_to_pb(&created, mask.count > 0U ? &mask : NULL, arena, &pb_doc) ||
        !sbuf_put_grpc_frame(&wire, pb_doc.ptr, pb_doc.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Failed to encode Document";
      return true;
    }
    *out_mutated = (svc->mutation_seq != prev_mut);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 3. `UpdateDocument` (`1: document`, `2: update_mask`, `3: mask`, `4: current_document`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("UpdateDocument"))) {
    femu_slice_t doc_pb = femu_slice_from_cstr("");
    femu_fs_mask_t umask = {NULL, 0U};
    bool has_umask = false;
    femu_fs_mask_t rmask = {NULL, 0U};
    femu_fs_precond_t pc = {0};

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed UpdateDocumentRequest";
        return true;
      }
      pos = next;
      if (femu_fs_grpc_range_field(fno, wt, 4U)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed length";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        if (fno == 1U) doc_pb = sl;
        else if (fno == 2U) {
          if (!pb_parse_mask_msg(sl, arena, &umask)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed update_mask";
            return true;
          }
          has_umask = true;
        } else if (fno == 3U && !pb_parse_mask_msg(sl, arena, &rmask)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed mask";
          return true;
        } else if (fno == 4U && !pb_parse_precond_msg(sl, &pc)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed current_document";
          return true;
        }
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed payload";
          return true;
        }
        pos = sn;
      }
    }

    femu_slice_t doc_name;
    femu_value_t fields;
    if (!femu_fs_pb_to_doc_fields(doc_pb, arena, &doc_name, &fields)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = s_fs_map_detail ? s_fs_map_detail : "Malformed Document";
      return true;
    }
    femu_fs_doc_t updated;
    femu_svc_err_t err = femu_fs_update_doc(
        svc,
        doc_name,
        &fields,
        has_umask ? &umask : NULL,
        (pc.has_exists || pc.has_update_time) ? &pc : NULL,
        &auth,
        admin_bypass,
        now,
        arena,
        &updated);
    if (err != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, err, out_grpc_msg);
      return true;
    }
    femu_slice_t pb_doc;
    svc_buf_t wire;
    sbuf_init(&wire, NULL, 256U);
    if (!femu_fs_doc_to_pb(&updated, rmask.count > 0U ? &rmask : NULL, arena, &pb_doc) ||
        !sbuf_put_grpc_frame(&wire, pb_doc.ptr, pb_doc.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Failed to encode Document";
      return true;
    }
    *out_mutated = (svc->mutation_seq != prev_mut);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 4. `DeleteDocument` (`1: name`, `2: current_document`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("DeleteDocument"))) {
    femu_slice_t doc_name = femu_slice_from_bytes(NULL, 0U);
    femu_fs_precond_t pc = {0};
    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed DeleteDocumentRequest";
        return true;
      }
      pos = next;
      if (fno == 1U && wt == 2U) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed name";
          return true;
        }
        doc_name = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
      } else if (fno == 2U && wt == 2U) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U ||
            !pb_parse_precond_msg(femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf)), &pc)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed current_document";
          return true;
        }
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed payload";
          return true;
        }
        pos = sn;
      }
    }

    femu_svc_err_t err = femu_fs_delete_doc(
        svc,
        doc_name,
        (pc.has_exists || pc.has_update_time) ? &pc : NULL,
        &auth,
        admin_bypass,
        now,
        arena);
    if (err != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, err, out_grpc_msg);
      if (err == FEMU_SVC_ERR_INVALID_ARGUMENT && doc_name.len && !memchr(doc_name.ptr, 0, doc_name.len)) {
        const char *detail = fs_doc_name_refusal(arena, doc_name, true);
        if (detail) *out_grpc_msg = detail;
        if (arena->allocation_failed) {
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
        }
      }
      return true;
    }
    svc_buf_t wire;
    sbuf_init(&wire, NULL, 16U);
    if (!sbuf_put_grpc_frame(&wire, NULL, 0U) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    *out_mutated = (svc->mutation_seq != prev_mut);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 5. `BeginTransaction` (`1: database`, `2: TransactionOptions options`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("BeginTransaction"))) {
    femu_slice_t db_res = femu_slice_from_cstr("");
    parsed_tx_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.is_read_only = false; /* Default on `BeginTransaction` is `ReadWrite` */

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed BeginTransactionRequest";
        return true;
      }
      pos = next;
      if (femu_fs_grpc_range_field(fno, wt, 2U)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
        if (fno == 1U) db_res = sl;
        else if (!pb_parse_tx_options_msg(sl, false, arena, &opts)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed TransactionOptions";
          return true;
        }
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }
    femu_slice_t proj, db;
    if (!parse_database_resource_name(db_res, &proj, &db)) {
      grpc_database_refusal(arena, db_res, "Invalid database name", out_grpc_status, out_grpc_msg);
      return true;
    }
    uint8_t tok32[FEMU_TX_TOKEN_BYTES];
    femu_svc_err_t be = tx_begin(svc, admin_bypass, opts.mode_read_only, proj, db, opts.concurrency_mode, opts.is_read_only, opts.has_read_time, opts.read_time_ns, opts.retry_tok, now, tok32);
    if (be != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, be, out_grpc_msg);
      return true;
    }
    /* `BeginTransactionResponse { 1: bytes transaction }` */
    uint8_t resp_pb[2U + FEMU_TX_TOKEN_BYTES];
    resp_pb[0] = 0x0AU;
    resp_pb[1] = (uint8_t)FEMU_TX_TOKEN_BYTES;
    memcpy(resp_pb + 2U, tok32, FEMU_TX_TOKEN_BYTES);
    svc_buf_t wire;
    sbuf_init(&wire, NULL, 64U);
    if (!sbuf_put_grpc_frame(&wire, resp_pb, sizeof(resp_pb)) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 6. `Rollback` (`1: database`, `2: bytes transaction`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("Rollback"))) {
    femu_slice_t db_res = femu_slice_from_cstr("");
    femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed RollbackRequest";
        return true;
      }
      pos = next;
      if (femu_fs_grpc_range_field(fno, wt, 2U)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        if (fno == 1U) db_res = sl;
        else tx_tok = sl;
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }
    femu_slice_t proj, db;
    if (!parse_database_resource_name(db_res, &proj, &db) || tx_tok.len == 0U) {
      grpc_database_refusal(arena, db_res, "Invalid RollbackRequest", out_grpc_status, out_grpc_msg);
      return true;
    }
    femu_svc_err_t re = tx_rollback(svc, proj, db, tx_tok, now);
    if (re != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, re, out_grpc_msg);
      if (re == FEMU_SVC_ERR_ABORTED) *out_grpc_msg = fs_err_text(svc, re, *out_grpc_msg);
      return true;
    }
    svc_buf_t wire;
    sbuf_init(&wire, NULL, 16U);
    if (!sbuf_put_grpc_frame(&wire, NULL, 0U) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 7. `Commit` (`1: database`, `2: repeated Write writes`, `3: bytes transaction`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("Commit"))) {
    femu_slice_t db_res = femu_slice_from_cstr("");
    bool has_tx = false;
    femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
    size_t wcnt = 0U;

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      uint8_t tag_error = femu_pb_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next);
      if (tag_error != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed CommitRequest";
        return true;
      }
      pos = next;
      if (femu_fs_grpc_range_field(fno, wt, 3U)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        if (fno == 1U) db_res = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        else if (fno == 2U) wcnt++;
        else if (pl > pf) {
          has_tx = true;
          tx_tok = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        }
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (femu_pb_skip((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }

    femu_slice_t proj, db;
    if (!parse_database_resource_name(db_res, &proj, &db)) {
      grpc_database_refusal(arena, db_res, "Invalid database name", out_grpc_status, out_grpc_msg);
      return true;
    }

    fs_write_op_t *ops = NULL;
    if (wcnt > 0U) {
      size_t bytes = femu_fs_grpc_array_bytes(wcnt, sizeof(*ops), SIZE_MAX);
      ops = bytes ? (fs_write_op_t *)femu_arena_alloc(arena, bytes) : NULL;
      if (ops == NULL) {
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      size_t wi = 0U;
      pos = 0U;
      while (pos < lim) {
        uint32_t fno = 0U, next = 0U;
        uint8_t wt = 0U;
        (void)femu_pb_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next);
        pos = next;
        if (fno == 2U && wt == 2U) {
          uint32_t pf = 0U, pl = 0U;
          (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl);
          if (!pb_parse_write_msg(
                  femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf)), arena, &ops[wi])) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = s_fs_map_detail ? s_fs_map_detail : "Malformed Write";
            return true;
          }
          wi++;
          pos = pl;
        } else {
          uint32_t sn = 0U;
          (void)femu_pb_skip((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn);
          pos = sn;
        }
      }
    }

    femu_cow_btree_t final_tree;
    fs_staged_write_t *staged = NULL;
    femu_i128_t commit_ns = now;
    bool has_mut = false;
    femu_tx_entry_t *matched_tx = NULL;
    femu_fs_charge_cache_t cache = {0};
    femu_fs_charge_cache_t *previous = femu_fs_charge_cache;
    femu_fs_charge_cache = &cache;
    femu_svc_err_t serr = stage_write_batch(svc, FEMU_FS_ROUTE_COMMIT,
                                            proj,
                                            db,
                                            ops,
                                            wcnt,
                                            has_tx,
                                            tx_tok,
                                            &auth,
                                            admin_bypass,
                                            now,
                                            arena,
                                            &final_tree,
                                            &staged,
                                            &commit_ns,
                                            &has_mut,
                                            &matched_tx, NULL, false);
    femu_fs_charge_cache = previous;
    femu_arena_destroy(&cache.arena);
    if (serr != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, serr, out_grpc_msg);
      return true;
    }

    /* Encode `CommitResponse { 1: repeated WriteResult write_results, 2: Timestamp commit_time }` */
    svc_buf_t pb_resp;
    sbuf_init(&pb_resp, arena, 128U);
    for (size_t i = 0U; i < wcnt; i++) {
      if (!encode_pb_write_result_msg(&pb_resp, 1U, &staged[fs_pipeline_pending(matched_tx) + i])) {
        pb_resp.oom = true;
      }
    }
    if ((wcnt != 0U || (matched_tx && matched_tx->pipeline_count) || (svc->profile.kind == FEMU_PROFILE_STRICT && matched_tx && matched_tx->read_performed)) &&
        !encode_pb_timestamp_msg(&pb_resp, 2U, femu_services_i128_to_ts(commit_ns))) {
      pb_resp.oom = true;
    }
    svc_buf_t wire;
    sbuf_init(&wire, NULL, femu_fs_grpc_hint(pb_resp.len, 16U, SIZE_MAX));
    if (pb_resp.oom || !sbuf_put_grpc_frame(&wire, pb_resp.buf, pb_resp.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&pb_resp);
      sbuf_free(&wire);
      femu_btree_destroy(&final_tree);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    sbuf_free(&pb_resp);

    femu_svc_err_t publish_error = try_commit_staged_write_batch(
        svc, proj, db, &final_tree, staged, wcnt, &auth, admin_bypass, has_mut, now, commit_ns, matched_tx);
    if (publish_error != FEMU_SVC_OK) {
      free(*out_framed_heap);
      *out_framed_heap = NULL;
      *out_framed_len = 0U;
      *out_grpc_status = svc_err_to_grpc_code(svc, publish_error, out_grpc_msg);
      return true;
    }
    *out_mutated = (svc->mutation_seq != prev_mut);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 8. `BatchGetDocuments` (`1: database, 2: repeated documents, 3: mask, 4: tx, 5: new_tx, 7: read_time`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("BatchGetDocuments"))) {
    femu_slice_t db_res = femu_slice_from_cstr("");
    femu_fs_mask_t mask = {NULL, 0U};
    bool has_tx = false, has_new_tx = false, has_rt = false;
    femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
    parsed_tx_opts_t ntx_opts;
    memset(&ntx_opts, 0, sizeof(ntx_opts));
    femu_timestamp_t rts = {0};
    size_t dcnt = 0U;

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      uint8_t tag_error = femu_pb_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next);
      if (tag_error != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed BatchGetDocumentsRequest";
        return true;
      }
      pos = next;
      if (femu_fs_grpc_batch_get_field(fno, wt)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
        if (fno == 1U) db_res = sl;
        else if (fno == 2U) dcnt++;
        else if (fno == 3U && !pb_parse_mask_msg(sl, arena, &mask)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed mask";
          return true;
        } else if (fno == 4U) {
          has_tx = true;
          tx_tok = sl;
        } else if (fno == 5U) {
          if (!pb_parse_tx_options_msg(sl, true, arena, &ntx_opts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed new_transaction";
            return true;
          }
          has_new_tx = true;
        } else if (fno == 7U) {
          if (!pb_parse_timestamp(sl, true, &rts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed read_time";
            return true;
          }
          has_rt = true;
        }
      } else {
        uint32_t sn = 0U;
        if (femu_pb_skip((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }

    femu_slice_t proj, db;
    if (!parse_database_resource_name(db_res, &proj, &db)) {
      grpc_database_refusal(arena, db_res, "Invalid database name", out_grpc_status, out_grpc_msg);
      return true;
    }

    femu_slice_t *dnames = NULL;
    if (dcnt > 0U) {
      size_t bytes = femu_fs_grpc_array_bytes(dcnt, sizeof(*dnames), SIZE_MAX);
      dnames = bytes ? (femu_slice_t *)femu_arena_alloc(arena, bytes) : NULL;
      if (dnames == NULL) {
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      size_t di = 0U;
      pos = 0U;
      while (pos < lim) {
        uint32_t fno = 0U, next = 0U;
        uint8_t wt = 0U;
        (void)femu_pb_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next);
        pos = next;
        if (fno == 2U && wt == 2U) {
          uint32_t pf = 0U, pl = 0U;
          (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl);
          dnames[di] = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
          femu_doc_path_view_t dvw;
          if (fs_parse_doc_name(arena, dnames[di], &dvw) != FEMU_PATH_OK ||
              !femu_slice_eq(dvw.project_id, proj) || !femu_slice_eq(dvw.database_id, db)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = fs_err_text(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid document path");
            return true;
          }
          di++;
          pos = pl;
        } else {
          uint32_t sn = 0U;
          (void)femu_pb_skip((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn);
          pos = sn;
        }
      }
    }

    femu_tx_entry_t *rtx = NULL;
    const femu_cow_btree_t *rtree = svc->firestore_store;
    femu_i128_t read_ns = now;
    bool minted_tx = false;
    uint8_t new_tok[FEMU_TX_TOKEN_BYTES];
    femu_svc_err_t cerr = pb_resolve_read_consistency(svc, admin_bypass, proj, db, has_tx, tx_tok, has_new_tx, &ntx_opts, has_rt, rts, now, &rtx, &rtree, &read_ns, &minted_tx, new_tok);
    if (cerr != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, cerr, out_grpc_msg);
      return true;
    }

    femu_fs_doc_t *batch_docs;
    size_t found_count;
    bool raw = femu_fs_read_raw(admin_bypass, !admin_bypass &&
        femu_services_firestore_ruleset(svc, proj, db) != NULL,
        femu_fs_default_budget(arena->max_total_bytes, FEMU_ARENA_MAX_TOTAL_BYTES, SIZE_MAX - 16U));
    if (!fs_grpc_batch_read(rtree, dnames, &dcnt, &mask, raw, arena, &batch_docs, &found_count)) {
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    femu_timestamp_t out_rts = femu_services_i128_to_ts(read_ns);
    svc_read_budget_t batch_budget;
    memset(&batch_budget, 0, sizeof(batch_budget));
    svc_buf_t wire;
    sbuf_init(&wire, NULL, 256U);

    if (minted_tx) {
      /* SDK transactions opened on the first read can await an independent write
       * inside the callback. Validate the pinned read set at commit in emulator mode. */
      rtx->optimistic_batch_read = svc->profile.kind != FEMU_PROFILE_STRICT;
      /* Frame 0: `BatchGetDocumentsResponse { 3: bytes transaction }` */
      uint8_t tx_frame[2U + FEMU_TX_TOKEN_BYTES];
      tx_frame[0] = 0x1AU;
      tx_frame[1] = (uint8_t)FEMU_TX_TOKEN_BYTES;
      memcpy(tx_frame + 2U, new_tok, FEMU_TX_TOKEN_BYTES);
      (void)sbuf_put_grpc_frame(&wire, tx_frame, sizeof(tx_frame));
    }

    for (size_t i = 0U; i < dcnt; i++) {
      femu_doc_path_view_t dvw;
      (void)femu_firestore_parse_document_path(dnames[i], &dvw);
      bool exists = i < found_count;
      femu_fs_doc_t doc = exists ? batch_docs[i] : (femu_fs_doc_t){0};
      femu_svc_err_t rerr = check_firestore_rules_query(svc,
                                                     &dvw,
                                                     FEMU_CEL_METHOD_GET,
                                                     &auth,
                                                     admin_bypass,
                                                     now,
                                                     exists ? &doc.fields_map : NULL,
                                                     false,
                                                     NULL,
                                                     false,
                                                     0LL,
                                                     false,
                                                     0LL,
                                                     rtree,
                                                     NULL,
                                                     FEMU_CEL_DOC_READS_SINGLE,
                                                     &batch_budget,
                                                     false, NULL, NULL,
                                                     arena);
      if (rerr != FEMU_SVC_OK) {
        sbuf_free(&wire);
        if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
        *out_grpc_status = svc_err_to_grpc_code(svc, rerr, out_grpc_msg);
        return true;
      }
      if (rtx != NULL && !tx_record_doc_read(rtx, dnames[i])) {
        sbuf_free(&wire);
        if (minted_tx) tx_slot_clear(svc, rtx);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      svc_buf_t item_pb;
      sbuf_init(&item_pb, arena, 128U);
      if (exists) {
        femu_slice_t doc_pb;
        if (!femu_fs_doc_to_pb(&doc, mask.count && doc.fields_map.kind != FEMU_VAL_BYTES ? &mask : NULL, arena, &doc_pb) ||
            !sbuf_put_tag_len(&item_pb, 1U, doc_pb.len) ||
            !sbuf_put(&item_pb, doc_pb.ptr, doc_pb.len)) {
          item_pb.oom = true;
        }
      } else {
        if (!sbuf_put_tag_len(&item_pb, 2U, dnames[i].len) ||
            !sbuf_put(&item_pb, dnames[i].ptr, dnames[i].len)) {
          item_pb.oom = true;
        }
      }
      if (!encode_pb_timestamp_msg(&item_pb, 4U, out_rts) || item_pb.oom ||
          !sbuf_put_grpc_frame(&wire, item_pb.buf, item_pb.len)) {
        sbuf_free(&item_pb);
        sbuf_free(&wire);
        if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      sbuf_free(&item_pb);
    }

    if (!sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 9. `RunQuery` (`1: parent, 2: structured_query, 5: tx, 6: new_tx, 7: read_time, 10: explain_options`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("RunQuery"))) {
    femu_slice_t parent_res = femu_slice_from_cstr("");
    femu_slice_t sq_pb = femu_slice_from_cstr("");
    bool has_sq = false, has_tx = false, has_new_tx = false, has_rt = false;
    fs_explain_t explain = FS_EXPLAIN_NONE;
    femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
    parsed_tx_opts_t ntx_opts;
    memset(&ntx_opts, 0, sizeof(ntx_opts));
    femu_timestamp_t rts = {0};

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      uint8_t tag_error = femu_pb_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next);
      if (tag_error != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed RunQueryRequest";
        return true;
      }
      pos = next;
      if (femu_fs_grpc_query_field(fno, wt)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
        if (fno == 1U) parent_res = sl;
        else if (fno == 2U) {
          has_sq = true;
          sq_pb = sl;
        } else if (fno == 5U) {
          has_tx = true;
          tx_tok = sl;
        } else if (fno == 6U) {
          if (!pb_parse_tx_options_msg(sl, true, arena, &ntx_opts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed new_transaction";
            return true;
          }
          has_new_tx = true;
        } else if (fno == 7U) {
          if (!pb_parse_timestamp(sl, true, &rts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed read_time";
            return true;
          }
          has_rt = true;
        } else if (fno == 10U && !fs_pb_explain_options(sl, &explain)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed explain_options";
          return true;
        }
      } else {
        uint32_t sn = 0U;
        if (femu_pb_skip((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }

    femu_slice_t proj, db, parent_rel;
    femu_structured_query_t sq;
    if (!has_sq) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "only structured queries are supported";
      return true;
    }
    if (!parse_parent_resource_name(parent_res, &proj, &db, &parent_rel) ||
        !pb_parse_structured_query_msg(sq_pb, parent_rel, arena, &sq)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = pb_query_reason("Invalid RunQueryRequest");
      return true;
    }

    femu_tx_entry_t *rtx = NULL;
    const femu_cow_btree_t *rtree = svc->firestore_store;
    femu_i128_t read_ns = now;
    bool minted_tx = false;
    uint8_t new_tok[FEMU_TX_TOKEN_BYTES];
    femu_svc_err_t cerr = pb_resolve_read_consistency(svc, admin_bypass, proj, db, has_tx, tx_tok, has_new_tx, &ntx_opts, has_rt, rts, now, &rtx, &rtree, &read_ns, &minted_tx, new_tok);
    if (cerr != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, cerr, out_grpc_msg);
      return true;
    }

    femu_fs_plan_t plan;
    femu_svc_err_t gerr = fs_index_gate(svc, svc->assertion_firestore, svc->worker_firestore, proj, db, &sq, false, NULL, 0U, explain, now, arena, &plan);
    if (gerr != FEMU_SVC_OK) {
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = svc_err_to_grpc_code(svc, gerr, out_grpc_msg);
      return true;
    }

    uint64_t explain_started = fs_monotonic_ns();
    femu_fs_doc_t *docs = NULL;
    size_t dcnt = 0U;
    size_t skipped = 0U;
    femu_svc_err_t qerr = fs_consume_query(
        svc, proj, db, &sq, rtree, true, &auth, admin_bypass, now, arena, &docs, &dcnt, &skipped,
        false, sq.order_count, false, rtx == NULL && explain == FS_EXPLAIN_NONE, NULL);
    if (qerr != FEMU_SVC_OK) {
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = svc_err_to_grpc_code(svc, qerr, out_grpc_msg);
      return true;
    }
    if (rtx != NULL && !tx_record_query_read(svc, rtx, proj, db, &sq, now, arena)) {
      if (minted_tx) tx_slot_clear(svc, rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    fs_explain_metrics_t metrics;
    if (explain != FS_EXPLAIN_NONE) {
      fs_explain_exec_t exec = {(int64_t)dcnt, (uint64_t)dcnt + skipped, false, 0U, 0U};
      if (explain == FS_EXPLAIN_ANALYZE && plan.scan_count > 0U) {
        femu_svc_err_t xerr = fs_explain_index_entries(svc, proj, db, rtree, &sq, false, NULL, 0U, &plan, now, arena,
                                                       &exec.index_entries);
        if (xerr != FEMU_SVC_OK) {
          if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
          *out_grpc_status = svc_err_to_grpc_code(svc, xerr, out_grpc_msg);
          return true;
        }
        exec.has_index_entries = true;
      }
      exec.duration_ns = femu_fs_query_elapsed(explain_started, fs_monotonic_ns());
      if (!fs_explain_metrics(&sq, false, NULL, 0U, &plan, explain == FS_EXPLAIN_ANALYZE ? &exec : NULL, arena,
                              &metrics)) {
        if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
    }

    femu_timestamp_t out_rts = femu_services_i128_to_ts(read_ns);
    if (femu_fs_stream_rows(dcnt, rtx != NULL, explain != FS_EXPLAIN_NONE, sq.select_present, skipped) &&
        femu_fs_query_array_fits(dcnt, 0U, SIZE_MAX / sizeof(*docs))) {
      /* Only unprojected raw rows borrow both name and entries from this exact tree.
       * Mixed or decoded rows keep the synchronous path, as does a failed handoff. */
      size_t raw_count = 0U;
      for (; raw_count < dcnt; raw_count++) {
        if (docs[raw_count].fields_map.kind != FEMU_VAL_BYTES) break;
      }
      if (raw_count == dcnt) {
        femu_grpc_producer_t *p = calloc(1U, sizeof(*p));
        if (p && femu_arena_init(&p->arena, 4096U) &&
            (p->docs = femu_arena_alloc(&p->arena, dcnt * sizeof(*docs))) != NULL) {
          memcpy(p->docs, docs, dcnt * sizeof(*docs));
          femu_btree_fork_view(rtree, &p->view);
          p->count = dcnt;
          p->at = out_rts;
          p->input = &kQueryProducer;
          *out_producer = p;
          *out_grpc_status = FEMU_GRPC_OK;
          *out_grpc_msg = "";
          return true;
        }
        femu_grpc_producer_free(p);
      }
    }
    svc_buf_t wire;
    sbuf_init(&wire, NULL, 256U);

    /* Frames in the REST element order (reference `local.rs` query_responses): a new transaction
     * is a dedicated first frame that carries nothing else; a skipped count leads the documents,
     * or stands alone with the read time when no document follows. */
    if (minted_tx) {
      svc_buf_t txf;
      sbuf_init(&txf, arena, 32U);
      (void)sbuf_put_tag_len(&txf, 2U, FEMU_TX_TOKEN_BYTES);
      (void)sbuf_put(&txf, new_tok, FEMU_TX_TOKEN_BYTES);
      (void)sbuf_put_grpc_frame(&wire, txf.buf, txf.len);
      wire.oom |= txf.oom;
      sbuf_free(&txf);
    }
    uint32_t header = femu_fs_grpc_query_header(explain == FS_EXPLAIN_PLAN, dcnt, skipped);
    if (header == FEMU_FS_GRPC_PLAN_ONLY) {
      /* A plan-only explain answers the plan alone (`RunQueryResponse { 11: explain_metrics }`). */
      svc_buf_t mb;
      sbuf_init(&mb, arena, 128U);
      fs_explain_put_pb(&mb, 11U, &metrics);
      (void)sbuf_put_grpc_frame(&wire, mb.buf, mb.len);
      if (mb.oom) wire.oom = true;
      sbuf_free(&mb);
      dcnt = 0U;
    } else if (header == FEMU_FS_GRPC_READ_HEADER) {
      /* `RunQueryResponse { 3: read_time, 4?: skipped_results, 11?: explain_metrics }` */
      svc_buf_t hb;
      sbuf_init(&hb, arena, 64U);
      (void)encode_pb_timestamp_msg(&hb, 3U, out_rts);
      if (skipped > 0U) {
        (void)sbuf_put_byte(&hb, 0x20U); /* field 4, varint */
        (void)sbuf_put_varint(&hb, (uint64_t)skipped);
      }
      if (femu_fs_grpc_query_metrics(explain == FS_EXPLAIN_ANALYZE, 0U, dcnt)) fs_explain_put_pb(&hb, 11U, &metrics);
      (void)sbuf_put_grpc_frame(&wire, hb.buf, hb.len);
      if (hb.oom) wire.oom = true;
      sbuf_free(&hb);
    }

    if (!fs_grpc_query_rows(&wire, docs, dcnt, out_rts, explain == FS_EXPLAIN_ANALYZE ? &metrics : NULL, arena, NULL)) {
      sbuf_free(&wire);
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }

    if (!sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 10. `RunAggregationQuery` (`1: parent, 2: structured_aggregation_query, 4: tx, 5: new_tx, 6: read_time,
   * 8: explain_options`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("RunAggregationQuery"))) {
    femu_slice_t parent_res = femu_slice_from_cstr("");
    femu_slice_t saq_pb = femu_slice_from_cstr("");
    bool has_saq = false, has_tx = false, has_new_tx = false, has_rt = false;
    fs_explain_t explain = FS_EXPLAIN_NONE;
    femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
    parsed_tx_opts_t ntx_opts;
    memset(&ntx_opts, 0, sizeof(ntx_opts));
    femu_timestamp_t rts = {0};

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed RunAggregationQueryRequest";
        return true;
      }
      pos = next;
      if (femu_fs_grpc_aggregate_field(fno, wt)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
        if (fno == 1U) parent_res = sl;
        else if (fno == 2U) {
          has_saq = true;
          saq_pb = sl;
        } else if (fno == 4U) {
          has_tx = true;
          tx_tok = sl;
        } else if (fno == 5U) {
          if (!pb_parse_tx_options_msg(sl, true, arena, &ntx_opts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed new_transaction";
            return true;
          }
          has_new_tx = true;
        } else if (fno == 6U) {
          if (!pb_parse_timestamp(sl, true, &rts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed read_time";
            return true;
          }
          has_rt = true;
        } else if (fno == 8U && !fs_pb_explain_options(sl, &explain)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed explain_options";
          return true;
        }
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }

    femu_slice_t proj, db, parent_rel;
    femu_structured_query_t sq;
    femu_aggregation_t aggs[5];
    size_t agg_cnt = 0U;
    if (!has_saq || !parse_parent_resource_name(parent_res, &proj, &db, &parent_rel) ||
        !pb_parse_structured_agg_query_msg(saq_pb, parent_rel, arena, &sq, aggs, &agg_cnt)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = pb_query_reason("Invalid RunAggregationQueryRequest");
      return true;
    }

    bool zero_latest = femu_fs_grpc_latest_read(explain != FS_EXPLAIN_NONE, has_tx, has_new_tx, has_rt) &&
                       fs_all_counts_capped_at_zero(aggs, agg_cnt);
    femu_tx_entry_t *rtx = NULL;
    const femu_cow_btree_t *rtree = svc->firestore_store;
    femu_i128_t read_ns;
    bool minted_tx = false;
    uint8_t new_tok[FEMU_TX_TOKEN_BYTES];
    if (zero_latest) {
      read_ns = femu_i128_from_i64(-1000LL);
    } else {
      femu_svc_err_t cerr = pb_resolve_read_consistency(
          svc, admin_bypass, proj, db, has_tx, tx_tok, has_new_tx, &ntx_opts, has_rt, rts, now, &rtx, &rtree, &read_ns,
          &minted_tx, new_tok);
      if (cerr != FEMU_SVC_OK) {
        *out_grpc_status = svc_err_to_grpc_code(svc, cerr, out_grpc_msg);
        return true;
      }
    }

    femu_structured_query_t norm_q;
    femu_slice_t agg_req_fields[5];
    size_t agg_req_cnt = 0U;
    femu_svc_err_t perr = prepare_aggregation_query_plan(svc,
        &sq, aggs, agg_cnt, arena, &norm_q, NULL, agg_req_fields, &agg_req_cnt);
    if (perr != FEMU_SVC_OK) {
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = svc_err_to_grpc_code(svc, perr, out_grpc_msg);
      return true;
    }

    femu_fs_plan_t plan;
    femu_svc_err_t gerr = fs_index_gate(svc, svc->assertion_firestore, svc->worker_firestore, proj, db, &sq, true, aggs, agg_cnt, explain, now, arena, &plan);
    if (gerr != FEMU_SVC_OK) {
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = svc_err_to_grpc_code(svc, gerr, out_grpc_msg);
      return true;
    }

    uint64_t explain_started = fs_monotonic_ns();
    femu_map_entry_t *agg_ents = NULL;
    size_t agg_out_cnt = 0U;
    femu_svc_err_t aerr = femu_fs_run_aggregation_query(
        svc, proj, db, &sq, aggs, agg_cnt, rtree, &auth, admin_bypass, now, arena, &agg_ents, &agg_out_cnt);
    if (aerr != FEMU_SVC_OK) {
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = svc_err_to_grpc_code(svc, aerr, out_grpc_msg);
      return true;
    }
    fs_explain_metrics_t metrics;
    if (explain != FS_EXPLAIN_NONE) {
      fs_explain_exec_t exec = {1, 0U, false, 0U, 0U};
      femu_svc_err_t xerr = FEMU_SVC_OK;
      if (explain == FS_EXPLAIN_ANALYZE) {
        xerr = fs_explain_aggregation_exec(svc, proj, db, rtree, &sq, aggs, agg_cnt, &plan, explain_started, now, arena,
                                           &exec);
      }
      if (xerr == FEMU_SVC_OK && !fs_explain_metrics(&sq, true, aggs, agg_cnt, &plan,
                                                     explain == FS_EXPLAIN_ANALYZE ? &exec : NULL, arena, &metrics)) {
        xerr = FEMU_SVC_ERR_OOM;
      }
      if (xerr != FEMU_SVC_OK) {
        if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
        *out_grpc_status = svc_err_to_grpc_code(svc, xerr, out_grpc_msg);
        return true;
      }
    }
    if (rtx != NULL &&
        !tx_record_query_read_ex(
            svc, rtx, proj, db, &norm_q, agg_req_fields, agg_req_cnt, (femu_slice_t){0}, now, arena)) {
      if (minted_tx) tx_slot_clear(svc, rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }

    /* `AggregationResult { 2: map<string, Value> aggregate_fields }` */
    svc_buf_t res_pb;
    sbuf_init(&res_pb, arena, 128U);
    for (size_t i = 0U; i < agg_out_cnt; i++) {
      if (!encode_pb_map_entry_mode(&res_pb, agg_ents[i].key, agg_ents[i].value, 2U, 0U, false)) {
        res_pb.oom = true;
      }
    }
    /* `RunAggregationQueryResponse { 1: AggregationResult result, 2?: transaction, 3: read_time,
     * 10?: explain_metrics }`: a plan-only explain answers no result and no read time. */
    svc_buf_t resp_pb;
    sbuf_init(&resp_pb, arena, femu_fs_grpc_hint(res_pb.len, 64U, SIZE_MAX));
    if (explain != FS_EXPLAIN_PLAN) {
      (void)sbuf_put_tag_len(&resp_pb, 1U, res_pb.len);
      (void)sbuf_put(&resp_pb, res_pb.buf, res_pb.len);
    }
    if (minted_tx) {
      (void)sbuf_put_tag_len(&resp_pb, 2U, FEMU_TX_TOKEN_BYTES);
      (void)sbuf_put(&resp_pb, new_tok, FEMU_TX_TOKEN_BYTES);
    }
    if (explain != FS_EXPLAIN_PLAN) (void)encode_pb_timestamp_msg(&resp_pb, 3U, femu_services_i128_to_ts(read_ns));
    if (explain != FS_EXPLAIN_NONE) fs_explain_put_pb(&resp_pb, 10U, &metrics);
    bool res_oom = res_pb.oom;
    sbuf_free(&res_pb);

    svc_buf_t wire;
    sbuf_init(&wire, NULL, femu_fs_grpc_hint(resp_pb.len, 16U, SIZE_MAX));
    if (res_oom || resp_pb.oom || !sbuf_put_grpc_frame(&wire, resp_pb.buf, resp_pb.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&resp_pb);
      sbuf_free(&wire);
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    sbuf_free(&resp_pb);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  if (femu_slice_eq(rpc, femu_slice_from_cstr("ListCollectionIds"))) {
    grpc_list_collection_ids(svc, pb_req, admin_bypass, now, arena, out_grpc_status, out_grpc_msg, out_framed_heap,
                             out_framed_len);
    return true;
  }
  if (femu_slice_eq(rpc, femu_slice_from_cstr("PartitionQuery"))) {
    grpc_partition_query(svc, pb_req, admin_bypass, now, arena, out_grpc_status, out_grpc_msg, out_framed_heap,
                         out_framed_len);
    return true;
  }
  if (femu_slice_eq(rpc, femu_slice_from_cstr("ListDocuments"))) {
    grpc_list_documents(svc, pb_req, &auth, admin_bypass, now, arena, out_grpc_status, out_grpc_msg, out_framed_heap,
                        out_framed_len);
    return true;
  }
  if (femu_slice_eq(rpc, femu_slice_from_cstr("BatchWrite"))) {
    grpc_batch_write(svc, pb_req, &auth, admin_bypass, now, arena, out_grpc_status, out_grpc_msg, out_framed_heap,
                     out_framed_len);
    *out_mutated = (svc->mutation_seq != prev_mut);
    return true;
  }

  *out_grpc_status = FEMU_GRPC_UNIMPLEMENTED;
  *out_grpc_msg = "";
  return true;
}

bool femu_services_dispatch_grpc_framed(femu_services_t *svc,
                                        femu_slice_t grpc_path,
                                        femu_slice_t auth_header,
                                        femu_slice_t pb_req,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        uint32_t *out_grpc_status,
                                        const char **out_grpc_msg,
                                        uint8_t **out_framed_heap,
                                        size_t *out_framed_len,
                                        bool *out_mutated) {
  femu_grpc_producer_t *producer = NULL;
  bool handled = femu_services_dispatch_grpc_streaming(svc, grpc_path, auth_header, pb_req, now, arena,
      out_grpc_status, out_grpc_msg, out_framed_heap, out_framed_len, out_mutated, &producer);
  if (!producer) return handled;
  svc_buf_t wire;
  sbuf_init(&wire, NULL, 0U);
  bool ok = true;
  while (ok && !femu_grpc_producer_done(producer)) {
    uint8_t *frame;
    size_t len;
    ok = femu_grpc_producer_next(producer, &frame, &len, NULL) && sbuf_put(&wire, frame, len);
    free(frame);
  }
  femu_grpc_producer_free(producer);
  if (!ok || !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
    sbuf_free(&wire);
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "Out of memory";
  }
  return handled;
}

bool femu_services_dispatch_grpc_unary(femu_services_t *svc,
                                       femu_slice_t grpc_path,
                                       femu_slice_t auth_header,
                                       femu_slice_t pb_req,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       uint32_t *out_grpc_status,
                                       const char **out_grpc_msg,
                                       femu_slice_t *out_pb_resp) {
  uint8_t *framed = NULL;
  size_t framed_len = 0U;
  if (!femu_services_dispatch_grpc_framed(svc,
                                          grpc_path,
                                          auth_header,
                                          pb_req,
                                          now,
                                          arena,
                                          out_grpc_status,
                                          out_grpc_msg,
                                          &framed,
                                          &framed_len,
                                          NULL)) {
    return false;
  }
  if (femu_fs_grpc_unframe(*out_grpc_status, framed != NULL, framed_len)) {
    femu_slice_t unframed;
    size_t consumed = 0U;
    if (femu_grpc_parse_message(femu_slice_from_bytes(framed, framed_len), &unframed, &consumed) ==
        FEMU_WIRE_OK) {
      *out_pb_resp = femu_svc_arena_dup(arena, unframed);
    }
  } else {
    *out_pb_resp = femu_slice_from_bytes(NULL, 0U);
  }
  free(framed);
  return true;
}

/* --- Bidirectional gRPC `Write` Stream (`google.firestore.v1.Firestore/Write`) --- */

#include "femu_fs_write_policy.h"

_Static_assert(FEMU_WRITE_TERMINAL_ORDINARY == 0 && FEMU_WRITE_TERMINAL_FIRST_TOKEN == 1 &&
               FEMU_WRITE_TERMINAL_EMPTY_OPERATION == 2, "The transport and Write terminal classifications must agree");
_Static_assert(FEMU_JSON_NULL == 0 && FEMU_JSON_ARRAY == 5 && FEMU_GRPC_RESOURCE_EXHAUSTED == 8,
               "The Write policy uses the JSON and gRPC wire constants");

struct femu_grpc_write_stream {
  femu_write_terminal_t terminal;
  femu_grpc_appcheck_context_t *appcheck;
  bool handshake_done;
  uint64_t incarnation;
  char *project_id;
  size_t project_id_len;
  char *database_id;
  size_t database_id_len;
  char stream_id[48];
  size_t stream_id_len;
  uint8_t token_prefix[8];
  uint64_t issued_seq;
  uint64_t acked_seq;
};

femu_grpc_write_stream_t *femu_services_write_stream_create(const femu_services_t *svc) {
  femu_grpc_write_stream_t *ws =
      (femu_grpc_write_stream_t *)calloc(1U, sizeof(femu_grpc_write_stream_t));
  if (ws == NULL) return NULL;
  ws->incarnation = svc != NULL ? svc->stream_epoch : 1ULL;
  /* Stream tokens begin with these bytes: a stream is not opened with a prefix the CSPRNG did not give. */
  if (!femu_crypto_random_bytes(ws->token_prefix, sizeof(ws->token_prefix))) {
    free(ws);
    return NULL;
  }
  return ws;
}

void femu_services_write_stream_destroy(femu_grpc_write_stream_t *ws) {
  if (ws == NULL) return;
  free(ws->project_id);
  free(ws->database_id);
  free(ws);
}

femu_write_terminal_t femu_services_write_terminal(const femu_grpc_write_stream_t *ws) {
  return ws->terminal;
}

static bool write_has_no_operation(femu_slice_t write) {
  uint32_t pos = 0U;
  grpc_pb_field_t field;
  while (pos < write.len) {
    if (!grpc_pb_next_field(write, &pos, &field)) return false;
    if (femu_fs_write_operation(field.number)) return false;
  }
  return true;
}

static bool wc_listen_known_keys(const femu_json_val_t *object, const char *const *known, size_t count);

static bool wc_write_result(femu_arena_t *arena, const char *id, const uint8_t token[16],
                            const fs_staged_write_t *staged, size_t count, femu_i128_t commit_ns,
                            uint8_t **bytes, size_t *len) {
  femu_slice_t encoded;
  if (femu_base64_std_encode(femu_slice_from_bytes(token, 16U), arena, &encoded) != FEMU_CRYPTO_OK) return false;
  svc_buf_t b;
  sbuf_init(&b, NULL, 256U);
  b.arena = arena;
  b.own_heap = true;
  (void)sbuf_puts(&b, "[{\"streamToken\":");
  (void)sbuf_put_json_str(&b, encoded);
  if (id) {
    (void)sbuf_puts(&b, ",\"streamId\":");
    (void)sbuf_put_json_str(&b, femu_slice_from_cstr(id));
  }
  if (count) {
    char stamp[FEMU_RFC3339_MAX_BYTES];
    (void)femu_format_rfc3339(commit_ns, true, stamp, NULL);
    (void)sbuf_puts(&b, ",\"commitTime\":");
    (void)sbuf_put_json_str(&b, femu_slice_from_cstr(stamp));
  }
  (void)sbuf_puts(&b, ",\"writeResults\":[");
  for (size_t i = 0; i < count; i++) {
    if (i) (void)sbuf_put_byte(&b, ',');
    fs_put_write_result_json(&b, &staged[i]);
  }
  (void)sbuf_puts(&b, "]}]");
  return sbuf_finish_heap(&b, bytes, len);
}

static bool write_stream_step(bool web, femu_services_t *svc,
                                     femu_grpc_write_stream_t *ws,
                                     femu_slice_t auth_header,
                                     femu_slice_t pb_msg,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint32_t *out_grpc_status,
                                     const char **out_grpc_msg,
                                     uint8_t **out_framed_heap,
                                     size_t *out_framed_len,
                                     bool *out_mutated) {
  *out_framed_heap = NULL;
  *out_framed_len = 0U;
  if (out_mutated != NULL) *out_mutated = false;
  if (svc == NULL || ws == NULL) return false;
  ws->terminal = FEMU_WRITE_TERMINAL_ORDINARY;
  s_fs_map_detail = NULL;
  s_fs_decode_detail = NULL;
  svc->fs_err_detail = NULL;

  if (!web && femu_grpc_invalid_string(femu_slice_from_cstr("/google.firestore.v1.Firestore/Write"), pb_msg, false, arena,
                               out_grpc_status, out_grpc_msg)) return true;
  if (!femu_tx_incarnation_matches(ws->incarnation, svc->stream_epoch)) {
    *out_grpc_status = FEMU_GRPC_ABORTED;
    *out_grpc_msg = "the session was reset";
    return true;
  }

  /* `WriteRequest { 1: string database, 2: string stream_id, 3: repeated Write writes, 4: bytes stream_token }` */
  femu_slice_t db_res = femu_slice_from_cstr("");
  femu_slice_t stream_id = femu_slice_from_cstr("");
  femu_slice_t stream_tok = femu_slice_from_bytes(NULL, 0U);
  size_t wcnt = 0U;
  bool empty_operation = false;
  uint8_t raw[17];

  uint32_t pos = 0U, lim = (uint32_t)pb_msg.len;
  const femu_json_val_t *writes = NULL;
  femu_json_val_t root;
  if (web) {
    static const char *const keys[] = {"database", "streamId", "writes", "streamToken", "labels", "requestOptions"};
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "WriteRequest must be an object";
    femu_json_err_t error = femu_json_parse(pb_msg, arena, &root);
    uint32_t status = femu_fs_write_json_status(error == FEMU_JSON_ERR_OOM, error == FEMU_JSON_OK,
                                                 error == FEMU_JSON_OK && root.kind == FEMU_JSON_OBJECT);
    if (status != FEMU_GRPC_OK) {
      *out_grpc_status = status;
      if (status == FEMU_GRPC_RESOURCE_EXHAUSTED) *out_grpc_msg = "Out of memory";
      return true;
    }
    if (!wc_listen_known_keys(&root, keys, sizeof(keys) / sizeof(keys[0]))) {
      *out_grpc_msg = "Payload isn't valid for request.";
      return true;
    }
    const femu_json_val_t *database = femu_json_object_get(&root, femu_slice_from_cstr("database"));
    const femu_json_val_t *id = femu_json_object_get(&root, femu_slice_from_cstr("streamId"));
    const femu_json_val_t *token = femu_json_object_get(&root, femu_slice_from_cstr("streamToken"));
    if (database && database->kind == FEMU_JSON_STRING) db_res = database->u.str_val;
    if (id && id->kind == FEMU_JSON_STRING) stream_id = id->u.str_val;
    writes = femu_json_object_get(&root, femu_slice_from_cstr("writes"));
    uint32_t shape = femu_fs_write_json_array(writes != NULL, writes ? writes->kind : FEMU_JSON_NULL);
    if (shape == FEMU_FS_WRITE_BAD_ARRAY) {
      *out_grpc_msg = "writes must be an array";
      return true;
    }
    if (shape == FEMU_FS_WRITE_ARRAY) wcnt = writes->u.array_val.count;
    if (token && token->kind == FEMU_JSON_STRING) {
      femu_slice_t encoded = token->u.str_val;
      if (!femu_fs_create_bytes_text(encoded.ptr, encoded.len)) {
        *out_grpc_msg = "invalid base64";
        return true;
      }
      /* Only a 16-byte token can match. Retain one extra byte to distinguish longer inputs. */
      size_t used = 0U;
      uint32_t bits = 0U;
      uint8_t previous = 0U;
      for (size_t i = 0; i < encoded.len && used < sizeof(raw); i++) {
        uint32_t c = femu_fs_write_char(encoded.ptr[i]);
        if (c == FEMU_FS_WRITE_NO_BYTE) continue;
        uint8_t digit = FemuCrypto_b64std_decode_byte((uint8_t)c);
        uint32_t octet = femu_fs_write_octet(previous, digit, &bits);
        previous = digit;
        if (octet != FEMU_FS_WRITE_NO_BYTE) raw[used++] = (uint8_t)octet;
      }
      stream_tok = femu_slice_from_bytes(raw, used);
    }
    pos = lim;
  }
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed WriteRequest";
      return true;
    }
    pos = next;
    if (femu_fs_grpc_range_field(fno, wt, 4U)) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed field";
        return true;
      }
      femu_slice_t sl = femu_slice_from_bytes(pb_msg.ptr + pf, (size_t)(pl - pf));
      if (fno == 1U) db_res = sl;
      else if (fno == 2U) stream_id = sl;
      else if (fno == 3U) {
        wcnt++;
        if (ws->handshake_done && write_has_no_operation(sl)) empty_operation = true;
      } else stream_tok = sl;
      pos = pl;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_msg.ptr, lim, wt, pos, lim, &sn) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed field";
        return true;
      }
      pos = sn;
    }
  }

  femu_slice_t proj, db;
  ws->terminal = (femu_write_terminal_t)femu_fs_write_terminal(ws->handshake_done, empty_operation, stream_id.len,
                                                               stream_tok.len, wcnt);
  if (ws->terminal == FEMU_WRITE_TERMINAL_EMPTY_OPERATION) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "empty write operation";
    return true;
  }
  if (!ws->handshake_done) {
    uint32_t opening = femu_fs_write_handshake(db_res.len, stream_id.len, stream_tok.len, wcnt);
    if (opening == FEMU_FS_WRITE_MISSING_DATABASE) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "the first Write request must name the database";
      return true;
    }
    if (opening == FEMU_FS_WRITE_RESUME_ID) {
      *out_grpc_status = 9U; /* FAILED_PRECONDITION */
      *out_grpc_msg = "write stream resumption is not supported; start a new stream";
      return true;
    }
    if (opening == FEMU_FS_WRITE_RESUME_TOKEN) {
      *out_grpc_status = FEMU_GRPC_ABORTED;
      *out_grpc_msg = "resuming a stream not supported";
      return true;
    }
    if (opening == FEMU_FS_WRITE_NONEMPTY_BATCH || !parse_database_resource_name(db_res, &proj, &db)) {
      grpc_database_refusal(arena, db_res, "Write handshake requires database and empty writes", out_grpc_status, out_grpc_msg);
      return true;
    }
    if (!grpc_stream_parent_ids(proj, db, arena, out_grpc_status, out_grpc_msg)) return true;
    if (!femu_services_grpc_admit_appcheck(svc, ws->appcheck, auth_header, proj, now, arena,
                                         out_grpc_status, out_grpc_msg)) return true;
  }
  femu_cel_auth_t auth;
  bool admin_bypass = false;
  femu_slice_t ws_project = ws->project_id != NULL ? femu_slice_from_bytes((const uint8_t *)ws->project_id, ws->project_id_len)
                                                   : proj;
  femu_svc_err_t auth_err = FEMU_SVC_OK;
  if (!fs_extract_bearer(svc, auth_header, ws_project, now, arena, &auth, &admin_bypass, &auth_err, false, NULL)) {
    *out_grpc_status = svc_err_to_grpc_code(svc, auth_err, out_grpc_msg);
    return true;
  }

  if (!ws->handshake_done) {
    {
      bool live = false;
      femu_svc_err_t admit = svc->profile.kind == FEMU_PROFILE_STRICT ? fs_admit_database(svc, proj, db, arena)
                                                                      : fs_admin_refusal(svc, proj, db, arena, &live);
      if (admit != FEMU_SVC_OK) {
        *out_grpc_status = svc_err_to_grpc_code(svc, admit, out_grpc_msg);
        return true;
      }
    }
    size_t project_id_bytes = femu_fs_grpc_hint(proj.len, 1U, SIZE_MAX);
    ws->project_id = project_id_bytes ? (char *)malloc(project_id_bytes) : NULL;
    size_t database_id_bytes = femu_fs_grpc_hint(db.len, 1U, SIZE_MAX);
    ws->database_id = database_id_bytes ? (char *)malloc(database_id_bytes) : NULL;
    if (ws->project_id == NULL || ws->database_id == NULL) {
      free(ws->project_id);
      free(ws->database_id);
      ws->project_id = NULL;
      ws->database_id = NULL;
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    memcpy(ws->project_id, proj.ptr, proj.len);
    ws->project_id[proj.len] = '\0';
    ws->project_id_len = proj.len;
    memcpy(ws->database_id, db.ptr, db.len);
    ws->database_id[db.len] = '\0';
    ws->database_id_len = db.len;

    int sn = snprintf(ws->stream_id, sizeof(ws->stream_id), "fireemu-%" PRIu64, svc->next_write_stream_seq++);
    ws->stream_id_len = femu_fs_grpc_print_length(sn, sizeof(ws->stream_id));
    if (ws->stream_id_len == 0U) {
      free(ws->project_id);
      free(ws->database_id);
      ws->project_id = NULL;
      ws->database_id = NULL;
      ws->project_id_len = 0U;
      ws->database_id_len = 0U;
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Could not format Write stream ID";
      return true;
    }
    ws->issued_seq = 1ULL;
    ws->acked_seq = 1ULL;
    ws->handshake_done = true;

    uint8_t tok16[16];
    memcpy(tok16, ws->token_prefix, 8U);
    femu_tx_pack_u64_be(tok16 + 8U, ws->issued_seq);

    if (web) {
      if (!wc_write_result(arena, ws->stream_id, tok16, NULL, 0U, now, out_framed_heap, out_framed_len)) {
        *out_grpc_status = FEMU_GRPC_RESOURCE_EXHAUSTED;
        *out_grpc_msg = "Out of memory";
      } else {
        *out_grpc_status = FEMU_GRPC_OK;
        *out_grpc_msg = "";
      }
      return true;
    }
    /* `WriteResponse { 1: stream_id, 2: stream_token }` */
    svc_buf_t resp_pb;
    sbuf_init(&resp_pb, arena, 96U);
    (void)sbuf_put_tag_len(&resp_pb, 1U, ws->stream_id_len);
    (void)sbuf_put(&resp_pb, ws->stream_id, ws->stream_id_len);
    (void)sbuf_put_tag_len(&resp_pb, 2U, 16U);
    (void)sbuf_put(&resp_pb, tok16, 16U);

    svc_buf_t wire;
    sbuf_init(&wire, NULL, femu_fs_grpc_hint(resp_pb.len, 16U, SIZE_MAX));
    if (resp_pb.oom || !sbuf_put_grpc_frame(&wire, resp_pb.buf, resp_pb.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&resp_pb);
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    sbuf_free(&resp_pb);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* Subsequent `WriteRequest` frames (`ws->handshake_done == true`) */
  uint32_t ack = femu_fs_write_ack(db_res.len, stream_id.len, stream_tok.len);
  if (ack == FEMU_FS_WRITE_NAMED_ACK) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "database and stream_id must be omitted after handshake";
    return true;
  }
  uint64_t next_acked_seq = ws->acked_seq;
  if (ack != 0U) {
    if (ack == FEMU_FS_WRITE_SHORT_OR_LONG ||
        !femu_ct_slice_eq(femu_slice_from_bytes(stream_tok.ptr, 8U),
                          femu_slice_from_bytes(ws->token_prefix, 8U))) {
      *out_grpc_status = 9U; /* FAILED_PRECONDITION */
      *out_grpc_msg = "unknown write stream token";
      return true;
    }
    uint64_t tok_seq = femu_tx_unpack_u64_be(stream_tok.ptr + 8U);
    if (!FemuTxAggSpec_tx_write_seq_valid(ws->acked_seq, ws->issued_seq, tok_seq)) {
      *out_grpc_status = 9U; /* FAILED_PRECONDITION */
      *out_grpc_msg = "unknown write stream token";
      return true;
    }
    next_acked_seq = tok_seq;
  }

  proj = femu_slice_from_bytes((const uint8_t *)ws->project_id, ws->project_id_len);
  db = femu_slice_from_bytes((const uint8_t *)ws->database_id, ws->database_id_len);
  uint64_t prev_mut = svc->mutation_seq;

  fs_write_op_t *ops = NULL;
  if (wcnt > 0U) {
    size_t bytes = femu_fs_grpc_array_bytes(wcnt, sizeof(*ops), SIZE_MAX);
    ops = bytes ? (fs_write_op_t *)femu_arena_alloc(arena, bytes) : NULL;
    if (ops == NULL) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    if (web) {
      femu_svc_err_t err = fs_rest_parse_writes(svc, writes, ops, wcnt, arena, false);
      if (err != FEMU_SVC_OK) {
        *out_grpc_status = svc_err_to_grpc_code(svc, err, out_grpc_msg);
        return true;
      }
      /* fs_rest_decode_writes already rejects FEMU_WOP_NONE before staging. */
    }
    size_t wi = 0U;
    pos = web ? lim : 0U;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &fno, &wt, &next);
      pos = next;
      if (fno == 3U && wt == 2U) {
        uint32_t pf = 0U, pl = 0U;
        (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &pf, &pl);
        if (!pb_parse_write_msg(
                femu_slice_from_bytes(pb_msg.ptr + pf, (size_t)(pl - pf)), arena, &ops[wi])) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = s_fs_map_detail ? s_fs_map_detail : "Malformed Write";
          return true;
        }
        wi++;
        pos = pl;
      } else {
        uint32_t sn = 0U;
        (void)FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_msg.ptr, lim, wt, pos, lim, &sn);
        pos = sn;
      }
    }
  }

  femu_cow_btree_t final_tree;
  fs_staged_write_t *staged = NULL;
  femu_i128_t commit_ns = eff_firestore_now(svc, proj, db, now);
  bool has_mut = false;
  femu_tx_entry_t *unused_tx = NULL;
  if (wcnt > 0U) {
    if (fs_grpc_fault(svc, proj, "firestore.commit", web, &now, out_grpc_status, out_grpc_msg)) return true;
    femu_svc_err_t serr = stage_write_batch(svc, FEMU_FS_ROUTE_WRITE_STREAM,
                                            proj,
                                            db,
                                            ops,
                                            wcnt,
                                            false,
                                            femu_slice_from_bytes(NULL, 0U),
                                            &auth,
                                            admin_bypass,
                                            now,
                                            arena,
                                            &final_tree,
                                            &staged,
                                            &commit_ns,
                                            &has_mut,
                                            &unused_tx, NULL, false);
    if (serr != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, serr, out_grpc_msg);
      return true;
    }
  }

  uint64_t previous_seq = ws->issued_seq;
  ws->issued_seq = femu_fs_write_advance(previous_seq);
  uint8_t next_tok[16];
  memcpy(next_tok, ws->token_prefix, 8U);
  femu_tx_pack_u64_be(next_tok + 8U, ws->issued_seq);

  if (web) {
    if (!wc_write_result(arena, NULL, next_tok, staged, wcnt, commit_ns, out_framed_heap, out_framed_len)) {
      if (wcnt) femu_btree_destroy(&final_tree);
      ws->issued_seq = previous_seq;
      *out_grpc_status = FEMU_GRPC_RESOURCE_EXHAUSTED;
      *out_grpc_msg = "Out of memory";
      return true;
    }
  } else {
    /* `WriteResponse { 2: bytes stream_token, 3: repeated WriteResult, 4?: Timestamp commit_time }` */
    svc_buf_t resp_pb;
    sbuf_init(&resp_pb, arena, 128U);
    (void)sbuf_put_tag_len(&resp_pb, 2U, 16U);
    (void)sbuf_put(&resp_pb, next_tok, 16U);
    for (size_t i = 0U; i < wcnt; i++) {
      if (!encode_pb_write_result_msg(&resp_pb, 3U, &staged[i])) {
        resp_pb.oom = true;
      }
    }
    if (wcnt > 0U && !encode_pb_timestamp_msg(&resp_pb, 4U, femu_services_i128_to_ts(commit_ns))) {
      resp_pb.oom = true;
    }

    svc_buf_t wire;
    sbuf_init(&wire, NULL, femu_fs_grpc_hint(resp_pb.len, 16U, SIZE_MAX));
    if (resp_pb.oom || !sbuf_put_grpc_frame(&wire, resp_pb.buf, resp_pb.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&resp_pb);
      sbuf_free(&wire);
      if (wcnt > 0U) femu_btree_destroy(&final_tree);
      ws->issued_seq = previous_seq;
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    sbuf_free(&resp_pb);

  }

  if (wcnt > 0U) {
    femu_svc_err_t publish_error = try_commit_staged_write_batch(
        svc, proj, db, &final_tree, staged, wcnt, &auth, admin_bypass, has_mut, now, commit_ns, NULL);
    if (publish_error != FEMU_SVC_OK) {
      free(*out_framed_heap);
      *out_framed_heap = NULL;
      *out_framed_len = 0U;
      ws->issued_seq = previous_seq;
      *out_grpc_status = svc_err_to_grpc_code(svc, publish_error, out_grpc_msg);
      return true;
    }
  }
  ws->acked_seq = next_acked_seq;
  if (out_mutated != NULL) *out_mutated = (svc->mutation_seq != prev_mut);
  *out_grpc_status = FEMU_GRPC_OK;
  *out_grpc_msg = "";
  return true;
}

bool femu_services_write_stream_step(femu_services_t *svc,
                                     femu_grpc_write_stream_t *ws,
                                     femu_slice_t auth_header,
                                     femu_slice_t pb_msg,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint32_t *out_grpc_status,
                                     const char **out_grpc_msg,
                                     uint8_t **out_framed_heap,
                                     size_t *out_framed_len,
                                     bool *out_mutated) {
  return write_stream_step(false, svc, ws, auth_header, pb_msg, now, arena, out_grpc_status, out_grpc_msg,
                           out_framed_heap, out_framed_len, out_mutated);
}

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
                                     bool *out_mutated) {
  return write_stream_step(true, svc, ws, auth_header, json, now, arena, out_grpc_status, out_grpc_msg,
                           out_framed_heap, out_framed_len, out_mutated);
}

/* --- Bidirectional gRPC `Listen` Stream (`google.firestore.v1.Firestore/Listen`) --- */

#include "femu_fs_listen_policy.h"

typedef struct {
  char *doc_name;
  size_t doc_name_len;
  uint8_t *raw_val;
  size_t raw_val_len;
} listen_doc_snap_t;

typedef struct {
  bool active;
  bool assigned;
  int32_t target_id;
  bool is_docs_target;
  char **doc_names;
  size_t *doc_name_lens;
  size_t doc_count;
  bool has_q_arena;
  femu_arena_t q_arena;
  femu_structured_query_t sq;
  uint64_t tag_generation;
  uint8_t target_identity[8];
  uint8_t target_tag8[8];
  bool replay;
  listen_doc_snap_t *view;
  size_t view_count;
} listen_target_t;

struct femu_grpc_listen_stream {
  bool assertion_session;
  femu_grpc_listen_stream_t **link;
  femu_grpc_listen_stream_t *next;
  femu_grpc_appcheck_context_t *appcheck;
  bool webchannel;
  bool id_refused;
  bool has_opened_at;
  bool is_end_user;
  femu_i128_t opened_at;
  uint8_t wc_database_identity[8];
  uint8_t wc_database_tag[8];
  uint64_t wc_seen_version;
  bool bound_db;
  uint64_t incarnation;
  char *project_id;
  size_t project_id_len;
  char *database_id;
  size_t database_id_len;
  char *auth_hdr;
  size_t auth_hdr_len;
  uint32_t target_capacity;
  listen_target_t *targets;
};

bool femu_services_stream_matches_database(const femu_grpc_listen_stream_t *ls, const femu_grpc_write_stream_t *ws,
                                           femu_slice_t project, femu_slice_t database) {
  if (!ls && !ws) return false;
  const char *proj = ls ? ls->project_id : ws->project_id;
  const char *db = ls ? ls->database_id : ws->database_id;
  return proj && db &&
         femu_svc_same(project.ptr, project.len, (const uint8_t *)proj, ls ? ls->project_id_len : ws->project_id_len) &&
         femu_svc_same(database.ptr, database.len, (const uint8_t *)db, ls ? ls->database_id_len : ws->database_id_len);
}

void femu_services_grpc_stream_bind_appcheck(femu_grpc_listen_stream_t *listen, femu_grpc_write_stream_t *write,
                                           femu_grpc_appcheck_context_t *context) {
  if (listen) listen->appcheck = context;
  if (write) write->appcheck = context;
}

static void listen_free_view(listen_doc_snap_t *view, size_t cnt) {
  if (view == NULL) return;
  for (size_t i = 0U; i < cnt; i++) {
    free(view[i].doc_name);
    free(view[i].raw_val);
  }
  free(view);
}

static void listen_target_clear(listen_target_t *t) {
  if (t->doc_names != NULL) {
    for (size_t i = 0U; i < t->doc_count; i++) free(t->doc_names[i]);
    free(t->doc_names);
  }
  free(t->doc_name_lens);
  if (t->has_q_arena) {
    femu_arena_destroy(&t->q_arena);
  }
  listen_free_view(t->view, t->view_count);
  memset(t, 0, sizeof(*t));
}

void femu_services_listen_stream_open(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_slice_t auth_header,
                                      femu_slice_t default_project,
                                      femu_i128_t opened_at,
                                      femu_arena_t *arena) {
  if (ls == NULL) return;
  ls->opened_at = opened_at;
  ls->has_opened_at = true;
  if (svc != NULL && femu_fs_listen_probe(svc->rules_disabled, ls->webchannel, auth_header.len, arena != NULL)) {
    femu_cel_auth_t auth;
    bool admin_bypass = false;
    femu_svc_err_t auth_err = FEMU_SVC_OK;
    if (fs_extract_bearer(svc, auth_header, default_project, opened_at, arena, &auth, &admin_bypass, &auth_err, true, NULL)) {
      ls->is_end_user = femu_listen_is_end_user_grpc(ls->webchannel, auth.present, admin_bypass);
      return;
    }
    /* Named-session ID tokens carry their own project in `aud` (`rules.rs:960`). */
    if (auth_header.len > 7U && fs_ascii_word(auth_header.ptr, 7U, "bearer ")) {
      femu_slice_t tok = femu_slice_from_bytes(auth_header.ptr + 7U, auth_header.len - 7U);
      femu_jwt_verified_t jv;
      if (femu_jwt_decode_and_verify(tok, femu_slice_from_bytes(NULL, 0U), true, arena, &jv) == FEMU_CRYPTO_OK &&
          jv.payload.kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *jaud = femu_json_object_get(&jv.payload, femu_slice_from_cstr("aud"));
        if (jaud != NULL && jaud->kind == FEMU_JSON_STRING && jaud->u.str_val.len > 0U &&
            !femu_slice_eq(jaud->u.str_val, default_project) &&
            fs_extract_bearer(svc, auth_header, jaud->u.str_val, opened_at, arena, &auth, &admin_bypass, &auth_err,
                              true, NULL)) {
          ls->is_end_user = femu_listen_is_end_user_grpc(ls->webchannel, auth.present, admin_bypass);
        }
      }
    }
  }
}

bool femu_services_listen_stream_is_end_user(const femu_grpc_listen_stream_t *ls) {
  return ls != NULL && !ls->webchannel && ls->is_end_user;
}

bool femu_services_listen_stream_deadline_reached(const femu_services_t *svc,
                                                  const femu_grpc_listen_stream_t *ls,
                                                  femu_i128_t now) {
  if (svc == NULL || ls == NULL) return false;
  if (!femu_fs_listen_deadline(svc->rules_disabled, svc->profile.listen_stream_lifetime_one_hour,
                               femu_services_listen_stream_is_end_user(ls), ls->has_opened_at)) {
    return false;
  }
  femu_i128_t deadline;
  if (!femu_i128_checked_add(ls->opened_at, femu_i128_from_sec_nanos(3600, 0U), &deadline)) return false;
  return femu_i128_cmp(now, deadline) >= 0;
}

femu_grpc_listen_stream_t *femu_services_listen_stream_create_scoped(femu_services_t *svc, bool web, bool assertion, bool worker) {
  femu_grpc_listen_stream_t *ls =
      (femu_grpc_listen_stream_t *)calloc(1U, sizeof(femu_grpc_listen_stream_t));
  if (ls == NULL) return NULL;
  if (svc != NULL) {
    ls->link = &svc->listeners;
    ls->next = svc->listeners;
    if (ls->next) ls->next->link = &ls->next;
    svc->listeners = ls;
  }
  ls->webchannel = web;
  ls->assertion_session = femu_fs_assertion_listen(assertion, worker);
  ls->incarnation = svc != NULL ? svc->stream_epoch : 1ULL;
  return ls;
}

femu_grpc_listen_stream_t *femu_services_listen_stream_create(femu_services_t *svc) {
  return femu_services_listen_stream_create_scoped(svc, false, false, false);
}

femu_grpc_listen_stream_t *femu_services_wc_listen_stream_create(femu_services_t *svc) {
  return femu_services_listen_stream_create_scoped(svc, true, false, false);
}

/* The token authenticates a version and, in strict mode, the issuance timestamp
 * and a nonce. The scope tag is an HMAC input rather than a client-visible field. */
enum {
  WC_TOKEN_BODY = 32U,
  WC_TOKEN_MAC = 16U,
  WC_TOKEN_BYTES = WC_TOKEN_BODY + WC_TOKEN_MAC,
};

static void wc_listen_token_mac(const femu_services_t *svc, const uint8_t *body,
                                const uint8_t scope[8], uint8_t mac[32]) {
  uint8_t signed_data[8U + WC_TOKEN_BODY + 8U] = {0};
  memcpy(signed_data, "wclisten", 8U);
  _Static_assert(WC_TOKEN_BODY == 32U, "The scoped token has a 32-byte body");
  femu_fs_listen_token_suffix(signed_data + 8U, body, scope);
  femu_hmac_sha256(femu_slice_from_bytes(svc->wc_resume_key, sizeof svc->wc_resume_key),
                   femu_slice_from_bytes(signed_data, sizeof(signed_data)), mac);
}

static bool wc_listen_token_issue(const femu_services_t *svc, uint64_t version, const uint8_t scope[8],
                                  femu_timestamp_t read_time, uint8_t out[WC_TOKEN_BYTES]) {
  memset(out, 0, WC_TOKEN_BODY);
  femu_tx_pack_u64_be(out, version);
  if (svc->profile.kind == FEMU_PROFILE_STRICT) {
    femu_tx_pack_u64_be(out + 8U, (uint64_t)read_time.seconds);
    femu_tx_pack_u64_be(out + 16U, (uint64_t)read_time.nanos);
    if (!femu_crypto_random_bytes(out + 24U, 8U)) return false;
  }
  uint8_t mac[32];
  wc_listen_token_mac(svc, out, scope, mac);
  memcpy(out + WC_TOKEN_BODY, mac, WC_TOKEN_MAC);
  return true;
}

static bool wc_listen_token_matches(const femu_services_t *svc, femu_slice_t token, const uint8_t scope[8]) {
  if (token.len != WC_TOKEN_BYTES) return false;
  uint8_t mac[32];
  wc_listen_token_mac(svc, token.ptr, scope, mac);
  return femu_ct_slice_eq(femu_slice_from_bytes(token.ptr + WC_TOKEN_BODY, WC_TOKEN_MAC),
                          femu_slice_from_bytes(mac, WC_TOKEN_MAC));
}

static void unlink_listener(femu_grpc_listen_stream_t *ls) {
  if (ls->link == NULL) return;
  *ls->link = ls->next;
  if (ls->next) ls->next->link = ls->link;
  ls->link = NULL;
  ls->next = NULL;
}

static void detach_listeners(femu_services_t *svc) {
  while (svc->listeners) unlink_listener(svc->listeners);
}

/* Keep the reset on each existing target until the transport can drain it. A target added during backpressure already sees the replacement. */
void femu_services_replace_project(femu_services_t *svc, femu_slice_t project) {
  femu_svc_replace_generation(svc->db_incarnation, svc->mutation_seq, &svc->db_incarnation, &svc->mutation_seq);
  uint64_t owner = tx_project_hash(project);
  for (size_t i = 0U; i < svc->tx_capacity; i++) {
    femu_tx_entry_t *tx = &svc->txs[i];
    if (femu_tx_replaced(tx->state != FEMU_TX_SLOT_FREE, tx->project_hash64, owner)) tx_slot_clear(svc, tx);
  }
  for (femu_grpc_listen_stream_t *ls = svc->listeners; ls; ls = ls->next) {
    uint32_t match = femu_fs_listen_match(ls->bound_db, ls->project_id_len, project.len);
    if (!match || (match == FEMU_FS_LISTEN_COMPARE && memcmp(ls->project_id, project.ptr, project.len) != 0)) continue;
    for (size_t i = 0U; i < ls->target_capacity; i++) {
      if (ls->targets[i].active) ls->targets[i].replay = true;
    }
  }
}

void femu_services_listen_stream_destroy(femu_grpc_listen_stream_t *ls) {
  if (ls == NULL) return;
  unlink_listener(ls);
  for (size_t i = 0U; i < ls->target_capacity; i++) {
    if (ls->targets[i].active) listen_target_clear(&ls->targets[i]);
  }
  free(ls->targets);
  free(ls->project_id);
  free(ls->database_id);
  free(ls->auth_hdr);
  free(ls);
}

/* Encode `ListenResponse { 2: TargetChange { 1: type, 2: target_ids, 3?: Status, 4?: resume_token, 6?: read_time } }` */
static bool encode_listen_target_change_frame(svc_buf_t *wire,
                                              femu_arena_t *arena,
                                              uint32_t change_type,
                                              const int32_t *tids,
                                              size_t tid_cnt,
                                              bool has_cause,
                                              uint32_t cause_code,
                                              const char *cause_msg,
                                              femu_slice_t resume_tok,
                                              bool has_read_time,
                                              femu_timestamp_t read_ts) {
  svc_buf_t tc;
  sbuf_init(&tc, arena, 96U);
  if (change_type != 0U) {
    (void)sbuf_put_byte(&tc, 0x08U);
    (void)sbuf_put_varint(&tc, (uint64_t)change_type);
  }
  for (size_t i = 0U; i < tid_cnt; i++) {
    (void)sbuf_put_byte(&tc, 0x10U); /* `2: repeated int32 target_ids` */
    (void)sbuf_put_varint(&tc, femu_fs_listen_varint(tids[i]));
  }
  if (has_cause) {
    /* `3: google.rpc.Status { 1: int32 code, 2: string message }` */
    svc_buf_t st;
    sbuf_init(&st, arena, 48U);
    if (cause_code != 0U) {
      (void)sbuf_put_byte(&st, 0x08U);
      (void)sbuf_put_varint(&st, (uint64_t)cause_code);
    }
    size_t mlen = cause_msg != NULL ? strlen(cause_msg) : 0U;
    if (mlen > 0U) {
      (void)sbuf_put_tag_len(&st, 2U, mlen);
      (void)sbuf_put(&st, cause_msg, mlen);
    }
    (void)sbuf_put_tag_len(&tc, 3U, st.len);
    (void)sbuf_put(&tc, st.buf, st.len);
    tc.oom |= st.oom;
    sbuf_free(&st);
  }
  if (resume_tok.len > 0U) {
    (void)sbuf_put_tag_len(&tc, 4U, resume_tok.len);
    (void)sbuf_put(&tc, resume_tok.ptr, resume_tok.len);
  }
  if (has_read_time) {
    /* `read_time = 6` (note: NO field 5 on `TargetChange`!) */
    (void)encode_pb_timestamp_msg(&tc, 6U, read_ts);
  }

  svc_buf_t lr;
  sbuf_init(&lr, arena, femu_fs_grpc_hint(tc.len, 16U, SIZE_MAX));
  (void)sbuf_put_tag_len(&lr, 2U, tc.len); /* `ListenResponse.target_change = 2` */
  (void)sbuf_put(&lr, tc.buf, tc.len);
  bool ok = !tc.oom && !lr.oom && sbuf_put_grpc_frame(wire, lr.buf, lr.len);
  sbuf_free(&tc);
  sbuf_free(&lr);
  return ok;
}

/* Encode `ListenResponse { 3: DocumentChange { 1: Document, 5: target_ids, 6: removed_target_ids } }` */
static bool encode_listen_doc_change_frame(svc_buf_t *wire,
                                           femu_arena_t *arena,
                                           const femu_fs_doc_t *doc,
                                           const int32_t *added_tids,
                                           size_t added_cnt,
                                           const int32_t *removed_tids,
                                           size_t removed_cnt) {
  femu_slice_t doc_pb;
  if (!femu_fs_doc_to_pb(doc, NULL, arena, &doc_pb)) return false;
  svc_buf_t dc;
  sbuf_init(&dc, arena, femu_fs_grpc_hint(doc_pb.len, 32U, SIZE_MAX));
  (void)sbuf_put_tag_len(&dc, 1U, doc_pb.len);
  (void)sbuf_put(&dc, doc_pb.ptr, doc_pb.len);
  for (size_t i = 0U; i < added_cnt; i++) {
    (void)sbuf_put_byte(&dc, 0x28U); /* `5: repeated int32 target_ids` (`(5 << 3) | 0 = 0x28`) */
    (void)sbuf_put_varint(&dc, femu_fs_listen_varint(added_tids[i]));
  }
  for (size_t i = 0U; i < removed_cnt; i++) {
    (void)sbuf_put_byte(&dc, 0x30U); /* `6: repeated int32 removed_target_ids` (`(6 << 3) | 0 = 0x30`) */
    (void)sbuf_put_varint(&dc, femu_fs_listen_varint(removed_tids[i]));
  }
  svc_buf_t lr;
  sbuf_init(&lr, arena, femu_fs_grpc_hint(dc.len, 16U, SIZE_MAX));
  (void)sbuf_put_tag_len(&lr, 3U, dc.len); /* `ListenResponse.document_change = 3` */
  (void)sbuf_put(&lr, dc.buf, dc.len);
  bool ok = !dc.oom && !lr.oom && sbuf_put_grpc_frame(wire, lr.buf, lr.len);
  sbuf_free(&dc);
  sbuf_free(&lr);
  return ok;
}

/* Encode `ListenResponse { 4: DocumentDelete { 1: string document, 4: read_time, 6: removed_target_ids } }` */
static bool encode_listen_doc_delete_frame(svc_buf_t *wire,
                                           femu_arena_t *arena,
                                           femu_slice_t doc_name,
                                           int32_t removed_tid,
                                           femu_timestamp_t read_ts) {
  svc_buf_t dd;
  sbuf_init(&dd, arena, femu_fs_grpc_hint(doc_name.len, 32U, SIZE_MAX));
  (void)sbuf_put_tag_len(&dd, 1U, doc_name.len);
  (void)sbuf_put(&dd, doc_name.ptr, doc_name.len);
  (void)encode_pb_timestamp_msg(&dd, 4U, read_ts);
  (void)sbuf_put_byte(&dd, 0x30U); /* `6: repeated int32 removed_target_ids` */
  (void)sbuf_put_varint(&dd, femu_fs_listen_varint(removed_tid));

  svc_buf_t lr;
  sbuf_init(&lr, arena, femu_fs_grpc_hint(dd.len, 16U, SIZE_MAX));
  (void)sbuf_put_tag_len(&lr, 4U, dd.len); /* `ListenResponse.document_delete = 4` */
  (void)sbuf_put(&lr, dd.buf, dd.len);
  bool ok = !dd.oom && !lr.oom && sbuf_put_grpc_frame(wire, lr.buf, lr.len);
  sbuf_free(&dd);
  sbuf_free(&lr);
  return ok;
}

/* Encode `ListenResponse { 5: ExistenceFilter { 1: int32 target_id, 2: int32 count } }` */
static bool encode_listen_existence_filter_frame(svc_buf_t *wire,
                                                 femu_arena_t *arena,
                                                 int32_t tid,
                                                 size_t doc_count) {
  svc_buf_t ef;
  sbuf_init(&ef, arena, 24U);
  (void)sbuf_put_byte(&ef, 0x08U);
  (void)sbuf_put_varint(&ef, femu_fs_listen_varint(tid));
  if (doc_count > 0U) {
    (void)sbuf_put_byte(&ef, 0x10U);
    (void)sbuf_put_varint(&ef, (uint64_t)doc_count);
  }
  svc_buf_t lr;
  sbuf_init(&lr, arena, femu_fs_grpc_hint(ef.len, 8U, SIZE_MAX));
  (void)sbuf_put_tag_len(&lr, 5U, ef.len); /* `ListenResponse.filter = 5` */
  (void)sbuf_put(&lr, ef.buf, ef.len);
  bool ok = !ef.oom && !lr.oom && sbuf_put_grpc_frame(wire, lr.buf, lr.len);
  sbuf_free(&ef);
  sbuf_free(&lr);
  return ok;
}

/* Encode `ListenResponse { 6: DocumentRemove { 1: string document, 2: repeated int32 removed_target_ids, 4: read_time } }` */
static bool encode_listen_doc_remove_frame(svc_buf_t *wire,
                                           femu_arena_t *arena,
                                           femu_slice_t doc_name,
                                           int32_t removed_tid,
                                           femu_timestamp_t read_ts) {
  svc_buf_t dr;
  sbuf_init(&dr, arena, femu_fs_grpc_hint(doc_name.len, 32U, SIZE_MAX));
  (void)sbuf_put_tag_len(&dr, 1U, doc_name.len);
  (void)sbuf_put(&dr, doc_name.ptr, doc_name.len);
  (void)sbuf_put_byte(&dr, 0x10U); /* `2: repeated int32 removed_target_ids` */
  (void)sbuf_put_varint(&dr, femu_fs_listen_varint(removed_tid));
  (void)encode_pb_timestamp_msg(&dr, 4U, read_ts);

  svc_buf_t lr;
  sbuf_init(&lr, arena, femu_fs_grpc_hint(dr.len, 16U, SIZE_MAX));
  (void)sbuf_put_tag_len(&lr, 6U, dr.len); /* `ListenResponse.document_remove = 6` */
  (void)sbuf_put(&lr, dr.buf, dr.len);
  bool ok = !dr.oom && !lr.oom && sbuf_put_grpc_frame(wire, lr.buf, lr.len);
  sbuf_free(&dr);
  sbuf_free(&lr);
  return ok;
}

static femu_svc_err_t eval_listen_target_view(femu_services_t *svc,
                                              const femu_grpc_listen_stream_t *ls,
                                              const listen_target_t *t,
                                              const femu_cel_auth_t *auth,
                                              bool admin_bypass,
                                              femu_i128_t now,
                                              femu_arena_t *arena,
                                              femu_fs_doc_t **out_docs,
                                              listen_doc_snap_t **out_snaps,
                                              size_t *out_cnt) {
  *out_docs = NULL;
  *out_snaps = NULL;
  *out_cnt = 0U;
  femu_slice_t proj = femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len);
  femu_slice_t db = femu_slice_from_bytes((const uint8_t *)ls->database_id, ls->database_id_len);

  femu_fs_doc_t *docs = NULL;
  size_t dcnt = 0U;

  if (t->is_docs_target) {
    if (t->doc_count > 0U) {
      size_t bytes = femu_fs_grpc_array_bytes(t->doc_count, sizeof(*docs), SIZE_MAX);
      docs = bytes ? (femu_fs_doc_t *)femu_arena_alloc(arena, bytes) : NULL;
      if (docs == NULL) return FEMU_SVC_ERR_OOM;
    }
    svc_read_budget_t budget;
    memset(&budget, 0, sizeof(budget));
    for (size_t i = 0U; i < t->doc_count; i++) {
      femu_slice_t dn = femu_slice_from_bytes((const uint8_t *)t->doc_names[i], t->doc_name_lens[i]);
      femu_doc_path_view_t dvw;
      if (fs_parse_doc_name(arena, dn, &dvw) != FEMU_PATH_OK ||
          !femu_slice_eq(dvw.project_id, proj) || !femu_slice_eq(dvw.database_id, db)) {
        return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
      bool exists = false;
      femu_fs_doc_t doc;
      if (!load_stored_doc(svc->firestore_store, dn, arena, &exists, &doc)) {
        return FEMU_SVC_ERR_OOM;
      }
      femu_svc_err_t rerr = check_firestore_rules_query(svc,
                                                     &dvw,
                                                     FEMU_CEL_METHOD_GET,
                                                     auth,
                                                     admin_bypass,
                                                     now,
                                                     exists ? &doc.fields_map : NULL,
                                                     false,
                                                     NULL,
                                                     false,
                                                     0LL,
                                                     false,
                                                     0LL,
                                                     NULL,
                                                     NULL,
                                                     FEMU_CEL_DOC_READS_SINGLE,
                                                     &budget,
                                                     false, NULL, NULL,
                                                     arena);
      if (rerr != FEMU_SVC_OK) return rerr;
      if (exists) {
        docs[dcnt++] = doc;
      }
    }
  } else {
    if (femu_fs_listen_ordered_query(svc->profile.kind == FEMU_PROFILE_STRICT, t->sq.order_count)) {
      femu_svc_err_t gate = fs_partition_strict_order(svc, arena, &t->sq);
      if (gate != FEMU_SVC_OK) return gate;
    }
    if (femu_fs_listen_index_gate(svc->profile.kind == FEMU_PROFILE_STRICT, t->sq.order_count != 0U, t->sq.where != NULL)) {
      femu_svc_err_t gate = fs_index_gate(svc, ls->assertion_session, false, proj, db, &t->sq, false, NULL, 0U, FS_EXPLAIN_NONE, now, arena, NULL);
      if (gate != FEMU_SVC_OK) return gate;
    }
    femu_svc_err_t qerr = femu_fs_run_query_ex(
        svc, proj, db, &t->sq, NULL, true, auth, admin_bypass, now, arena, &docs, &dcnt, NULL);
    if (qerr != FEMU_SVC_OK) return qerr;
  }

  listen_doc_snap_t *snaps = NULL;
  if (dcnt > 0U) {
    snaps = (listen_doc_snap_t *)calloc(dcnt, sizeof(listen_doc_snap_t));
    if (snaps == NULL) return FEMU_SVC_ERR_OOM;
    for (size_t i = 0U; i < dcnt; i++) {
      femu_slice_t raw = femu_slice_from_bytes(NULL, 0U);
      (void)femu_btree_get(svc->firestore_store, docs[i].name, &raw);
      size_t name_bytes = femu_fs_grpc_hint(docs[i].name.len, 1U, SIZE_MAX);
      snaps[i].doc_name = name_bytes ? (char *)malloc(name_bytes) : NULL;
      snaps[i].raw_val = (uint8_t *)malloc(raw.len == 0U ? 1U : raw.len);
      if (snaps[i].doc_name == NULL || snaps[i].raw_val == NULL) {
        listen_free_view(snaps, dcnt);
        return FEMU_SVC_ERR_OOM;
      }
      memcpy(snaps[i].doc_name, docs[i].name.ptr, docs[i].name.len);
      snaps[i].doc_name[docs[i].name.len] = '\0';
      snaps[i].doc_name_len = docs[i].name.len;
      if (raw.len > 0U) memcpy(snaps[i].raw_val, raw.ptr, raw.len);
      snaps[i].raw_val_len = raw.len;
    }
  }
  *out_docs = docs;
  *out_snaps = snaps;
  *out_cnt = dcnt;
  return FEMU_SVC_OK;
}

static void listen_bind_tag(uint64_t generation, const uint8_t identity[8], uint8_t tag[8]) {
  uint8_t input[16], digest[32];
  femu_tx_pack_u64_be(input, generation);
  memcpy(input + 8U, identity, 8U);
  femu_sha256(femu_slice_from_bytes(input, sizeof(input)), digest);
  memcpy(tag, digest, 8U);
}

static femu_svc_err_t listen_snapshot(femu_services_t *svc, femu_grpc_listen_stream_t *ls,
                                      femu_i128_t now, uint64_t *version, femu_i128_t *read_ns) {
  femu_slice_t project = femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len);
  femu_slice_t database = femu_slice_from_bytes((const uint8_t *)ls->database_id, ls->database_id_len);
  femu_fs_timeline_t *timeline = fs_timeline_get(svc, project, database);
  if (timeline == NULL) return FEMU_SVC_ERR_OOM;
  /* 両トランスポートで世代を版に含める。WebChannelのMACは置換後も同じスコープで検証する。 */
  uint8_t packed[8], snapshot[8];
  femu_tx_pack_u64_be(packed, timeline->wc_version);
  listen_bind_tag(timeline->generation, packed, snapshot);
  /* 同じ世代と書き込み回数でも別起動の再開トークンは受け付けない。 */
  uint8_t boot_version[32];
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(snapshot, sizeof snapshot), boot_version);
  *version = femu_tx_unpack_u64_be(boot_version);
  if (ls->webchannel) {
    memcpy(ls->wc_database_tag, ls->wc_database_identity, 8U);
  } else {
    listen_bind_tag(*version, ls->wc_database_identity, ls->wc_database_tag);
  }
  for (size_t i = 0U; i < ls->target_capacity; i++) {
    listen_target_t *t = &ls->targets[i];
    if (ls->webchannel && t->active) {
      memcpy(t->target_tag8, t->target_identity, 8U);
    } else if (t->active && t->is_docs_target) {
      listen_bind_tag(*version, t->target_identity, t->target_tag8);
    } else if (femu_fs_listen_rebind(t->active, t->tag_generation, timeline->generation)) {
      listen_bind_tag(timeline->generation, t->target_identity, t->target_tag8);
      t->tag_generation = timeline->generation;
    }
  }
  /* Listen snapshots (both WebChannel and gRPC) sample the database clock without raising the commit floor. */
  *read_ns = fs_timeline_read_instant(timeline, now);
  return FEMU_SVC_OK;
}

bool femu_services_listen_stream_step(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_slice_t auth_header,
                                      femu_slice_t pb_msg,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint32_t *out_grpc_status,
                                      const char **out_grpc_msg,
                                      uint8_t **out_framed_heap,
                                      size_t *out_framed_len) {
  return femu_services_listen_stream_step_to(svc, ls, auth_header, pb_msg, now, arena, out_grpc_status,
                                             out_grpc_msg, out_framed_heap, out_framed_len, NULL);
}

bool femu_services_listen_id_refused(const femu_grpc_listen_stream_t *ls) {
  return ls->id_refused;
}

/* The token of an answer that names no target: `own`, the only target's, or one of the whole database in `buffer`,
 * which every target of the stream resumes from. */
static femu_slice_t listen_global_token(const femu_grpc_listen_stream_t *ls, uint64_t version, femu_slice_t own,
                                        uint8_t buffer[16]) {
  size_t active = 0U;
  for (size_t i = 0U; i < ls->target_capacity; i++) active += ls->targets[i].active ? 1U : 0U;
  if (!femu_fs_listen_shared_token(ls->webchannel, active)) return own;
  femu_tx_pack_u64_be(buffer, version);
  memcpy(buffer + 8U, ls->wc_database_tag, 8U);
  return femu_slice_from_bytes(buffer, 16U);
}

bool femu_services_listen_stream_step_to(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_slice_t auth_header,
                                      femu_slice_t pb_msg,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint32_t *out_grpc_status,
                                      const char **out_grpc_msg,
                                      uint8_t **out_framed_heap,
                                      size_t *out_framed_len,
                                      const femu_listen_sink_t *sink) {
  *out_framed_heap = NULL;
  *out_framed_len = 0U;
  if (svc == NULL || ls == NULL) return false;
  ls->id_refused = false;
  s_fs_map_detail = NULL;
  s_fs_decode_detail = NULL;
  svc->fs_err_detail = NULL;

  if (femu_grpc_invalid_string(femu_slice_from_cstr("/google.firestore.v1.Firestore/Listen"), pb_msg, false, arena,
                               out_grpc_status, out_grpc_msg)) return true;
  if (!femu_tx_incarnation_matches(ls->incarnation, svc->stream_epoch)) {
    *out_grpc_status = FEMU_GRPC_ABORTED;
    *out_grpc_msg = "the session was reset";
    return true;
  }
  if (!ls->has_opened_at) {
    ls->opened_at = now;
    ls->has_opened_at = true;
  }
  if (femu_services_listen_stream_deadline_reached(svc, ls, now)) {
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "the stream reached its one-hour lifetime";
    return true;
  }

  /* Save caller auth header for live `sync` re-evaluations */
  if (ls->auth_hdr == NULL && auth_header.len > 0U) {
    size_t auth_hdr_bytes = femu_fs_grpc_hint(auth_header.len, 1U, SIZE_MAX);
    ls->auth_hdr = auth_hdr_bytes ? (char *)malloc(auth_hdr_bytes) : NULL;
    if (ls->auth_hdr == NULL) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    memcpy(ls->auth_hdr, auth_header.ptr, auth_header.len);
    ls->auth_hdr[auth_header.len] = '\0';
    ls->auth_hdr_len = auth_header.len;
  }

  /* `ListenRequest { 1: string database, 2: Target add_target, 3: int32 remove_target, 4: labels }` */
  femu_slice_t db_res = femu_slice_from_cstr("");
  bool has_add = false, has_rem = false;
  femu_slice_t add_pb = femu_slice_from_cstr("");
  int32_t rem_tid = 0;

  uint32_t pos = 0U, lim = (uint32_t)pb_msg.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed ListenRequest";
      return true;
    }
    pos = next;
    uint32_t field = femu_fs_grpc_listen_field(fno, wt);
    bool conflict = femu_fs_listen_id_conflict(field, has_add, has_rem);
    if (field == 1U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed database";
        return true;
      }
      db_res = femu_slice_from_bytes(pb_msg.ptr + pf, (size_t)(pl - pf));
      pos = pl;
    } else if (field == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (conflict ||
          FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed add_target";
        return true;
      }
      has_add = true;
      add_pb = femu_slice_from_bytes(pb_msg.ptr + pf, (size_t)(pl - pf));
      pos = pl;
    } else if (field == 3U) {
      uint64_t rv = 0ULL;
      uint32_t vn = 0U;
      if (conflict ||
          FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &rv, &vn) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed remove_target";
        return true;
      }
      has_rem = true;
      rem_tid = (int32_t)femu_fs_pb_int32(rv);
      pos = vn;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_msg.ptr, lim, wt, pos, lim, &sn) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed field";
        return true;
      }
      pos = sn;
    }
  }

  femu_slice_t proj, db;
  /* firedart uses the documents root. Only accept that exact parent on emulator gRPC streams. */
  femu_slice_t relative;
  if ((has_add || (ls->bound_db && has_rem)) && !ls->webchannel && svc->profile.kind == FEMU_PROFILE_EMULATOR &&
      parse_parent_resource_name(db_res, &proj, &db, &relative) && !relative.len) {
    db_res.len -= sizeof("/documents") - 1U;
  }
  if (!ls->bound_db) {
    if (!parse_database_resource_name(db_res, &proj, &db)) {
      grpc_database_refusal(arena, db_res, "Listen requires database on first request", out_grpc_status, out_grpc_msg);
      return true;
    }
    if (!grpc_stream_parent_ids(proj, db, arena, out_grpc_status, out_grpc_msg)) return true;
    if (!femu_services_grpc_admit_appcheck(svc, ls->appcheck, auth_header, proj, now, arena,
                                         out_grpc_status, out_grpc_msg)) return true;
  }
  femu_cel_auth_t auth;
  memset(&auth, 0, sizeof(auth));
  bool admin_bypass = false;
  femu_slice_t ls_project = ls->bound_db ? femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len)
                                         : proj;
  if (svc->rules_disabled) {
    admin_bypass = true;
    ls->is_end_user = false;
  } else {
    femu_svc_err_t auth_err = FEMU_SVC_OK;
    if (!fs_extract_bearer(svc, auth_header, ls_project, now, arena, &auth, &admin_bypass, &auth_err, false, NULL)) {
      *out_grpc_status = svc_err_to_grpc_code(svc, auth_err, out_grpc_msg);
      return true;
    }
    ls->is_end_user = femu_listen_is_end_user_grpc(ls->webchannel, auth.present, admin_bypass);
    if (femu_services_listen_stream_deadline_reached(svc, ls, now)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "the stream reached its one-hour lifetime";
      return true;
    }
  }

  if (!ls->bound_db) {
    {
      bool live = false;
      femu_svc_err_t admit = svc->profile.kind == FEMU_PROFILE_STRICT ? fs_admit_database(svc, proj, db, arena)
                                                                      : fs_admin_refusal(svc, proj, db, arena, &live);
      if (admit != FEMU_SVC_OK) {
        *out_grpc_status = svc_err_to_grpc_code(svc, admit, out_grpc_msg);
        return true;
      }
    }
    /* Both transports bind once. Later changes affect new streams only. */
    femu_fs_admin_db_state_t state = femu_fs_admin_database_state(svc, proj, db);
    bool disabled = state == FEMU_FS_ADMIN_DB_REALTIME_DISABLED;
    if (!femu_fs_realtime_admit(svc->profile.kind == FEMU_PROFILE_STRICT, svc->profile.production_exact, disabled)) {
      *out_grpc_status = FEMU_GRPC_FAILED_PRECONDITION;
      static atomic_flag noted = ATOMIC_FLAG_INIT;
      if (!atomic_flag_test_and_set(&noted)) {
        fputs("note: firestore: Listen refused for database ", stderr);
        fs_rules_fput_quoted(stderr, "", db, db.len);
        fputs(" because realtimeUpdatesMode=DISABLED. Enable realtime updates to use Listen.\n", stderr);
      }
      *out_grpc_msg = "Realtime updates are disabled for this database.";
      return true;
    }
    size_t project_id_bytes = femu_fs_grpc_hint(proj.len, 1U, SIZE_MAX);
    ls->project_id = project_id_bytes ? (char *)malloc(project_id_bytes) : NULL;
    size_t database_id_bytes = femu_fs_grpc_hint(db.len, 1U, SIZE_MAX);
    ls->database_id = database_id_bytes ? (char *)malloc(database_id_bytes) : NULL;
    if (ls->project_id == NULL || ls->database_id == NULL) {
      free(ls->project_id);
      free(ls->database_id);
      ls->project_id = NULL;
      ls->database_id = NULL;
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    memcpy(ls->project_id, proj.ptr, proj.len);
    ls->project_id[proj.len] = '\0';
    ls->project_id_len = proj.len;
    memcpy(ls->database_id, db.ptr, db.len);
    ls->database_id[db.len] = '\0';
    ls->database_id_len = db.len;
    ls->bound_db = true;
  } else if (db_res.len && (!parse_database_resource_name(db_res, &proj, &db) ||
        !femu_slice_eq(proj, femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len)) ||
        !femu_slice_eq(db, femu_slice_from_bytes((const uint8_t *)ls->database_id, ls->database_id_len)))) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "Listen database mismatch";
    return true;
  }

  if (has_add && fs_grpc_fault(svc, ls_project, "firestore.read", ls->webchannel, &now, out_grpc_status, out_grpc_msg))
    return true;

  svc_buf_t wire;
  sbuf_init(&wire, NULL, 256U);
  wire.listen_sink = sink;

  if (has_rem) {
    for (size_t i = 0U; i < ls->target_capacity; i++) {
      if (ls->targets[i].active && ls->targets[i].target_id == rem_tid) {
        listen_target_clear(&ls->targets[i]);
        if (!encode_listen_target_change_frame(&wire,
                                               arena,
                                               2U, /* REMOVE */
                                               &rem_tid,
                                               1U,
                                               false,
                                               0U,
                                               NULL,
                                               femu_slice_from_bytes(NULL, 0U),
                                               false,
                                               (femu_timestamp_t){0})) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
          return true;
        }
        break;
      }
    }
    if (!sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  if (has_add) {
    /* Parse `Target { 2: QueryTarget, 3: DocumentsTarget, 4: resume_token, 5: target_id, 6: once, 11: read_time }` */
    int32_t tid = 0;
    bool once = false;
    bool has_qt = false, has_dt = false;
    bool has_resume_tok = false, has_resume_rt = false;
    femu_slice_t qt_pb = femu_slice_from_cstr("");
    femu_slice_t dt_pb = femu_slice_from_cstr("");
    femu_slice_t resume_tok_sl = femu_slice_from_bytes(NULL, 0U);
    femu_timestamp_t resume_rts = {0};

    uint32_t tp = 0U, tlim = (uint32_t)add_pb.len;
    while (tp < tlim) {
      uint32_t tf = 0U, tn = 0U;
      uint8_t tw = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &tf, &tw, &tn) != 0U) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed Target";
        return true;
      }
      tp = tn;
      uint32_t target_field = femu_fs_grpc_target_field(tf, tw);
      bool conflict = femu_fs_listen_conflict(target_field, has_dt, has_qt, has_resume_tok, has_resume_rt);
      if (target_field == 2U) {
        uint32_t pf = 0U, pl = 0U;
        if (conflict ||
            FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &pf, &pl) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed QueryTarget";
          return true;
        }
        has_qt = true;
        qt_pb = femu_slice_from_bytes(add_pb.ptr + pf, (size_t)(pl - pf));
        tp = pl;
      } else if (target_field == 3U) {
        uint32_t pf = 0U, pl = 0U;
        if (conflict ||
            FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &pf, &pl) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed DocumentsTarget";
          return true;
        }
        has_dt = true;
        dt_pb = femu_slice_from_bytes(add_pb.ptr + pf, (size_t)(pl - pf));
        tp = pl;
      } else if (target_field == 4U) {
        uint32_t pf = 0U, pl = 0U;
        if (conflict ||
            FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &pf, &pl) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed resume_token";
          return true;
        }
        has_resume_tok = (pl > pf);
        resume_tok_sl = femu_slice_from_bytes(add_pb.ptr + pf, (size_t)(pl - pf));
        tp = pl;
      } else if (target_field == 11U) {
        uint32_t pf = 0U, pl = 0U;
        if (conflict ||
            FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &pf, &pl) != 0U ||
            !pb_parse_timestamp_msg(femu_slice_from_bytes(add_pb.ptr + pf, (size_t)(pl - pf)), &resume_rts)) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed Target read_time";
          return true;
        }
        has_resume_rt = true;
        tp = pl;
      } else if (target_field == 5U) {
        uint64_t tv = 0ULL;
        uint32_t vn = 0U;
        if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &tv, &vn) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed target_id";
          return true;
        }
        tid = (int32_t)femu_fs_pb_int32(tv);
        tp = vn;
      } else if (target_field == 6U) {
        uint64_t ov = 0ULL;
        uint32_t vn = 0U;
        if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &ov, &vn) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed once";
          return true;
        }
        once = (ov != 0ULL);
        tp = vn;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tw, tp, tlim, &sn) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed Target field";
          return true;
        }
        tp = sn;
      }
    }

    /* Track only IDs up to the slot count. Larger explicit IDs cannot affect the first gap. */
    bool automatic = tid == 0;
    bool has_assigned = false, duplicate = false;
    uint8_t used[FEMU_MAX_LISTEN_TARGETS];
    if (automatic) memset(used, 0, ls->target_capacity);
    listen_target_t *slot = NULL;
    for (size_t i = 0U; i < ls->target_capacity; i++) {
      listen_target_t *current = &ls->targets[i];
      if (!current->active) {
        if (slot == NULL) slot = current;
        continue;
      }
      if (current->assigned) has_assigned = true;
      if (current->target_id == tid) duplicate = true;
      uint32_t occupied = femu_fs_listen_occupied(automatic, current->target_id, ls->target_capacity);
      if (occupied < ls->target_capacity) used[occupied] = 1U;
    }
    uint32_t decision = femu_listen_admission(tid, svc->profile.kind == FEMU_PROFILE_STRICT, has_assigned,
                                               duplicate, slot == NULL && ls->target_capacity == FEMU_MAX_LISTEN_TARGETS,
                                               !has_qt && !has_dt);
    if (decision == FEMU_LISTEN_NEGATIVE_ID || decision == FEMU_LISTEN_MIXED_IDS) {
      sbuf_free(&wire);
      ls->id_refused = true;
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = decision == FEMU_LISTEN_NEGATIVE_ID ? "target_id must not be negative" :
          "an explicit target_id cannot follow a server-assigned one on this stream";
      return true;
    }
    if (decision == FEMU_LISTEN_FULL) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_RESOURCE_EXHAUSTED;
      *out_grpc_msg = "this Listen stream already holds 1000 targets";
      return true;
    }
    if (automatic) tid = 1 + (int32_t)femu_listen_first_gap(used, ls->target_capacity);
    if (decision == FEMU_LISTEN_DUPLICATE_ID || decision == FEMU_LISTEN_MISSING_TYPE) {
      char message[64];
      const char *cause = "target without target_type";
      uint32_t code = FEMU_GRPC_INVALID_ARGUMENT;
      if (decision == FEMU_LISTEN_DUPLICATE_ID) {
        (void)snprintf(message, sizeof(message), "Target ID already exists: %" PRId32, tid);
        cause = message;
        code = FEMU_GRPC_ALREADY_EXISTS;
      }
      if (!encode_listen_target_change_frame(&wire, arena, 2U, &tid, 1U, true, code, cause,
                                             femu_slice_from_bytes(NULL, 0U), false, (femu_timestamp_t){0}) ||
          !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      *out_grpc_status = FEMU_GRPC_OK;
      *out_grpc_msg = "";
      return true;
    }

    if (slot == NULL) {
      /* Document buffers, query arena chunks and views live outside the relocatable slot table. */
      uint32_t previous = ls->target_capacity;
      listen_target_t *grown = femu_wc_grow_targets(ls->targets, &ls->target_capacity, sizeof(*grown));
      if (grown == NULL) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      ls->targets = grown;
      slot = &grown[previous];
    }
    memset(slot, 0, sizeof(*slot));
    slot->target_id = tid;
    slot->assigned = automatic;
    const char *query_refusal = NULL;
    static const char unsupported_nearest[] = "Listen does not support findNearest targets";

    if (has_dt) {
      /* `DocumentsTarget { repeated string documents = 2 }` (note: field 2, NOT 1!) */
      slot->is_docs_target = true;
      size_t dcnt = 0U;
      uint32_t dp = 0U, dlim = (uint32_t)dt_pb.len;
      while (dp < dlim) {
        uint32_t df = 0U, dn = 0U;
        uint8_t dw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)dt_pb.ptr, dlim, dp, dlim, &df, &dw, &dn) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed DocumentsTarget";
          return true;
        }
        dp = dn;
        if (df == 2U && dw == 2U) {
          uint32_t pf = 0U, pl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)dt_pb.ptr, dlim, dp, dlim, &pf, &pl) != 0U) {
            sbuf_free(&wire);
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed document name";
            return true;
          }
          dcnt++;
          dp = pl;
        } else {
          uint32_t sn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)dt_pb.ptr, dlim, dw, dp, dlim, &sn) != 0U) {
            sbuf_free(&wire);
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed field";
            return true;
          }
          dp = sn;
        }
      }
      if (dcnt > 0U) {
        slot->doc_names = (char **)calloc(dcnt, sizeof(char *));
        slot->doc_name_lens = (size_t *)calloc(dcnt, sizeof(size_t));
        if (slot->doc_names == NULL || slot->doc_name_lens == NULL) {
          listen_target_clear(slot);
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
          return true;
        }
        size_t di = 0U;
        dp = 0U;
        while (dp < dlim) {
          uint32_t df = 0U, dn = 0U;
          uint8_t dw = 0U;
          (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)dt_pb.ptr, dlim, dp, dlim, &df, &dw, &dn);
          dp = dn;
          if (df == 2U && dw == 2U) {
            uint32_t pf = 0U, pl = 0U;
            (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)dt_pb.ptr, dlim, dp, dlim, &pf, &pl);
            size_t slen = (size_t)(pl - pf);
            size_t name_bytes = femu_fs_grpc_hint(slen, 1U, SIZE_MAX);
            slot->doc_names[di] = name_bytes ? (char *)malloc(name_bytes) : NULL;
            if (slot->doc_names[di] == NULL) {
              slot->doc_count = di;
              listen_target_clear(slot);
              sbuf_free(&wire);
              *out_grpc_status = FEMU_GRPC_INTERNAL;
              *out_grpc_msg = "Out of memory";
              return true;
            }
            if (slen > 0U) memcpy(slot->doc_names[di], dt_pb.ptr + pf, slen);
            slot->doc_names[di][slen] = '\0';
            slot->doc_name_lens[di] = slen;
            di++;
            dp = pl;
          } else {
            uint32_t sn = 0U;
            (void)FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)dt_pb.ptr, dlim, dw, dp, dlim, &sn);
            dp = sn;
          }
        }
        slot->doc_count = di;
      }
    } else {
      /* `QueryTarget { 1: string parent, 2: StructuredQuery structured_query }` */
      femu_slice_t q_parent = femu_slice_from_cstr("");
      femu_slice_t sq_pb = femu_slice_from_cstr("");
      bool has_sq = false;
      uint32_t qp = 0U, qlim = (uint32_t)qt_pb.len;
      while (qp < qlim) {
        uint32_t qf = 0U, qn = 0U;
        uint8_t qw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)qt_pb.ptr, qlim, qp, qlim, &qf, &qw, &qn) != 0U) {
          listen_target_clear(slot);
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed QueryTarget";
          return true;
        }
        qp = qn;
        if (femu_fs_grpc_range_field(qf, qw, 2U)) {
          uint32_t pf = 0U, pl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)qt_pb.ptr, qlim, qp, qlim, &pf, &pl) != 0U) {
            listen_target_clear(slot);
            sbuf_free(&wire);
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed QueryTarget field";
            return true;
          }
          if (qf == 1U) q_parent = femu_slice_from_bytes(qt_pb.ptr + pf, (size_t)(pl - pf));
          else {
            has_sq = true;
            sq_pb = femu_slice_from_bytes(qt_pb.ptr + pf, (size_t)(pl - pf));
          }
          qp = pl;
        } else {
          uint32_t sn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)qt_pb.ptr, qlim, qw, qp, qlim, &sn) != 0U) {
            listen_target_clear(slot);
            sbuf_free(&wire);
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed QueryTarget field";
            return true;
          }
          qp = sn;
        }
      }
      femu_slice_t proj = femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len);
      femu_slice_t db = femu_slice_from_bytes((const uint8_t *)ls->database_id, ls->database_id_len);
      femu_slice_t parent_rel = femu_slice_from_cstr("");
      bool parent_valid = false, same_project = false, same_database = false;
      if (q_parent.len > 0U) {
        femu_slice_t qproj, qdb;
        parent_valid = parse_parent_resource_name(q_parent, &qproj, &qdb, &parent_rel);
        same_project = parent_valid && femu_slice_eq(qproj, proj);
        same_database = parent_valid && femu_slice_eq(qdb, db);
      }
      if (!femu_arena_init(&slot->q_arena, 2048U)) {
        listen_target_clear(slot);
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      slot->has_q_arena = true;
      size_t selectors = 0U;
      s_fs_decode_detail = s_fs_map_detail = NULL;
      bool decoded = !has_sq || pb_parse_structured_query_counted(sq_pb, parent_rel, &slot->q_arena, &slot->sq, &selectors, true);
      {
        uint32_t scope = femu_listen_query_scope(parent_valid, same_project, same_database, has_sq, selectors,
                                                 slot->sq.all_descendants);
        if (scope == FEMU_QUERY_BAD_PARENT) {
          query_refusal = fs_doc_name_refusal(arena, q_parent, false);
          if (!query_refusal && femu_fs_document_name_quotable(q_parent.len))
            query_refusal = fs_fmt(arena, "invalid parent: %.*s", (int)q_parent.len, (const char *)q_parent.ptr);
          if (!query_refusal) query_refusal = "invalid parent";
        } else if (scope == FEMU_QUERY_FOREIGN_PARENT) {
          query_refusal = "query parent does not belong to the stream database";
        } else if (scope == FEMU_QUERY_MISSING) {
          query_refusal = "query target requires a structured_query";
        } else if (scope == FEMU_QUERY_MULTIPLE) {
          query_refusal = "StructuredQuery.from cannot have more than one collection selector.";
        } else {
          slot->sq.all_descendants = scope == FEMU_QUERY_DESCENDANTS;
        }
      }
      const bool scope_refusal = query_refusal != NULL;
      /* A decoded filter refusal belongs to this target. Malformed wire data still ends the stream. */
      if (!decoded && !query_refusal) query_refusal = pb_query_reason(NULL);
      if (!decoded && !query_refusal) {
        const bool exhausted = slot->q_arena.allocation_failed;
        listen_target_clear(slot);
        sbuf_free(&wire);
        if (exhausted) {
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
          return true;
        }
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed StructuredQuery";
        return true;
      }
      if (!scope_refusal && slot->sq.find_nearest.present) query_refusal = unsupported_nearest;
    }

    femu_fs_doc_t *docs = NULL;
    listen_doc_snap_t *snaps = NULL;
    size_t dcnt = 0U;
    femu_svc_err_t verr = query_refusal ? fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, query_refusal) :
        eval_listen_target_view(svc, ls, slot, &auth, admin_bypass, now, arena, &docs, &snaps, &dcnt);
    if (verr == FEMU_SVC_ERR_OOM) {
      listen_target_clear(slot);
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    if (verr != FEMU_SVC_OK) {
      /* Per-target rules denial or invalid target keeps stream alive and emits `REMOVE` with `cause` */
      const char *cmsg = NULL;
      uint32_t ccode = svc_err_to_grpc_code(svc, verr, &cmsg);
      if (query_refusal == unsupported_nearest) ccode = FEMU_GRPC_UNIMPLEMENTED;
      /* A path diagnostic may borrow its text from the target's query arena. */
      /* Missing indexes fail during execution, after admission of the target. */
      bool admitted = femu_fs_listen_admitted(ls->webchannel, has_dt, verr == FEMU_SVC_ERR_FAILED_PRECONDITION);
      bool encoded = (!admitted || encode_listen_target_change_frame(&wire, arena, 1U, &tid, 1U, false, 0U, NULL,
                                                                    (femu_slice_t){0}, false, (femu_timestamp_t){0})) &&
                     encode_listen_target_change_frame(&wire, arena, 2U /* REMOVE */, &tid, 1U, true, ccode, cmsg,
                                                        femu_slice_from_bytes(NULL, 0U), false, (femu_timestamp_t){0});
      listen_target_clear(slot);
      if (!encoded || !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      *out_grpc_status = FEMU_GRPC_OK;
      *out_grpc_msg = "";
      return true;
    }

    slot->active = true;
    slot->view = snaps;
    slot->view_count = dcnt;

    /* Keep the target identity independent of the database generation so live targets can rebind on replay. */
    {
      uint8_t pre[32] = {0};
      femu_tx_pack_u64_be(pre, has_dt || ls->webchannel ? 0U : svc->stream_epoch);
      uint32_t pl = (uint32_t)ls->project_id_len, dl = (uint32_t)ls->database_id_len;
      femu_fs_listen_pack_length(pre + 8U, pl);
      femu_fs_listen_pack_length(pre + 12U, dl);
      pre[16] = has_dt ? 1U : 0U;
      femu_slice_t raw_t = has_dt ? dt_pb : qt_pb;
      size_t tot = femu_fs_grpc_name_size(ls->project_id_len, ls->database_id_len, raw_t.len, 17U, SIZE_MAX);
      uint8_t *tbuf = tot ? (uint8_t *)femu_arena_alloc(arena, tot) : NULL;
      if (tbuf == NULL) {
        listen_target_clear(slot);
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      memcpy(tbuf, pre, 17U);
      if (ls->project_id_len > 0U) memcpy(tbuf + 17U, ls->project_id, ls->project_id_len);
      if (ls->database_id_len > 0U) memcpy(tbuf + 17U + ls->project_id_len, ls->database_id, ls->database_id_len);
      {
        uint8_t db_hash[32];
        /* A reserved discriminator keeps global and document scopes distinct. A gRPC token outlives the stream's epoch,
         * as that of a document does: its version already names the generation. */
        tbuf[16] = 2U;
        if (!ls->webchannel) memset(tbuf, 0, 8U);
        femu_sha256(femu_slice_from_bytes(tbuf, tot - raw_t.len), db_hash);
        memcpy(ls->wc_database_identity, db_hash, sizeof(ls->wc_database_identity));
        memcpy(tbuf, pre, 17U);
      }
      if (raw_t.len > 0U) memcpy(tbuf + (tot - raw_t.len), raw_t.ptr, raw_t.len);
      uint8_t thash[32];
      femu_sha256(femu_slice_from_bytes(tbuf, tot), thash);
      memcpy(slot->target_identity, thash, 8U);
    }

    femu_i128_t read_ns;
    uint64_t snapshot_version;
    femu_svc_err_t clock_error = listen_snapshot(svc, ls, now, &snapshot_version, &read_ns);
    if (clock_error != FEMU_SVC_OK) {
      listen_target_clear(slot);
      sbuf_free(&wire);
      *out_grpc_status = svc_err_to_grpc_code(svc, clock_error, out_grpc_msg);
      return true;
    }
    femu_timestamp_t read_ts = femu_services_i128_to_ts(read_ns);
    uint8_t rtok_buf[16];
    femu_tx_pack_u64_be(rtok_buf, snapshot_version);
    memcpy(rtok_buf + 8U, slot->target_tag8, 8U);
    femu_slice_t rtok = femu_slice_from_bytes(rtok_buf, 16U);
    uint8_t shared_buf[16];

    uint8_t wc_global_buf[WC_TOKEN_BYTES];
    uint8_t wc_current_buf[WC_TOKEN_BYTES];
    femu_slice_t current_token = rtok;
    femu_slice_t global_token = listen_global_token(ls, snapshot_version, rtok, shared_buf);
    femu_timestamp_t resume_time = read_ts;
    bool skip_all_initial = false;
    bool emit_reset_first = false;
    bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
    uint32_t resume = femu_fs_listen_resume(ls->webchannel, has_dt, has_resume_tok, has_resume_rt);
    if (resume == FEMU_FS_LISTEN_WEB || resume == FEMU_FS_LISTEN_DOC_TOKEN) {
      if (resume_tok_sl.ptr != NULL) {
        uint64_t version = resume_tok_sl.len >= 8U ? femu_tx_unpack_u64_be(resume_tok_sl.ptr) : 0U;
        bool valid = false;
        if (ls->webchannel) {
          valid = wc_listen_token_matches(svc, resume_tok_sl, ls->wc_database_tag) ||
                  (!strict && wc_listen_token_matches(svc, resume_tok_sl, slot->target_tag8));
        } else if (resume_tok_sl.len == 16U) {
          /* Accept both database-scoped global tokens (multi-target gRPC Listen) and per-target tokens. */
          uint8_t expected[8], db_expected[8];
          listen_bind_tag(version, slot->target_identity, expected);
          listen_bind_tag(version, ls->wc_database_identity, db_expected);
          valid = memcmp(resume_tok_sl.ptr + 8U, db_expected, sizeof(db_expected)) == 0 ||
                  memcmp(resume_tok_sl.ptr + 8U, expected, sizeof(expected)) == 0;
        }
        uint32_t action = femu_wc_resume_action(valid, strict && has_resume_tok,
                                                version, snapshot_version);
        if (action == FEMU_WC_RESUME_REFUSE) {
          listen_target_clear(slot);
          if (!encode_listen_target_change_frame(&wire, arena, 2U /* REMOVE */, &tid, 1U, true,
                  FEMU_GRPC_INVALID_ARGUMENT, "bad resume token", (femu_slice_t){0}, false, read_ts) ||
              !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
            sbuf_free(&wire);
            *out_grpc_status = FEMU_GRPC_INTERNAL;
            *out_grpc_msg = "Out of memory";
          } else {
            *out_grpc_status = FEMU_GRPC_OK;
            *out_grpc_msg = "";
          }
          return true;
        }
        skip_all_initial = action == FEMU_WC_RESUME_ACCEPT;
        emit_reset_first = action == FEMU_WC_RESUME_RESET;
        if (ls->webchannel && skip_all_initial && strict) {
          uint64_t seconds = femu_tx_unpack_u64_be(resume_tok_sl.ptr + 8U);
          resume_time.seconds = femu_fs_listen_signed(seconds);
          resume_time.nanos = (int32_t)femu_fs_pb_int32(femu_tx_unpack_u64_be(resume_tok_sl.ptr + 16U));
        }
      }
    }
    if (ls->webchannel) {
      if (!wc_listen_token_issue(svc, snapshot_version, ls->wc_database_tag, read_ts, wc_global_buf) ||
          (!strict && !wc_listen_token_issue(svc, snapshot_version, slot->target_tag8, read_ts, wc_current_buf))) {
        listen_target_clear(slot);
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Could not issue Listen token";
        return true;
      }
      ls->wc_seen_version = snapshot_version;
      global_token = femu_slice_from_bytes(wc_global_buf, sizeof(wc_global_buf));
      current_token = strict ? global_token : femu_slice_from_bytes(wc_current_buf, sizeof(wc_current_buf));
    } else if (resume == FEMU_FS_LISTEN_QUERY_TOKEN) {
      if (resume_tok_sl.len == 16U &&
          femu_tx_unpack_u64_be(resume_tok_sl.ptr) == snapshot_version &&
          (memcmp(resume_tok_sl.ptr + 8U, slot->target_tag8, 8U) == 0 ||
           memcmp(resume_tok_sl.ptr + 8U, ls->wc_database_tag, 8U) == 0)) {
        skip_all_initial = true;
      } else {
        /* Mutations/deletions or target/DB mismatch: emit RESET so the client synchronizes. */
        emit_reset_first = true;
      }
    }
    /* The view at an earlier read time is not kept: RESET makes the client replace what it holds, including documents
     * deleted since then. */
    if (resume == FEMU_FS_LISTEN_READ_TIME) emit_reset_first = true;

    bool ok_frames = encode_listen_target_change_frame(
        &wire, arena, 1U /* ADD */, &tid, 1U, false, 0U, NULL, femu_slice_from_bytes(NULL, 0U), false, read_ts);
    if (ok_frames && emit_reset_first) {
      ok_frames = encode_listen_target_change_frame(
          &wire, arena, 4U /* RESET */, &tid, 1U, false, 0U, NULL, femu_slice_from_bytes(NULL, 0U), false, read_ts);
    }
    uint32_t marker = femu_fs_listen_marker(ls->webchannel, has_dt, skip_all_initial, has_resume_tok, has_resume_rt);
    if (ok_frames && marker == FEMU_FS_LISTEN_NO_CHANGE) {
      femu_slice_t origin = svc->profile.kind == FEMU_PROFILE_STRICT ? resume_tok_sl : global_token;
      ok_frames = encode_listen_target_change_frame(
          &wire, arena, 0U /* NO_CHANGE */, NULL, 0U, false, 0U, NULL, origin, true, resume_time);
    }
    if (!skip_all_initial) {
      for (size_t i = 0U; ok_frames && i < dcnt; i++) {
        ok_frames = encode_listen_doc_change_frame(&wire, arena, &docs[i], &tid, 1U, NULL, 0U);
      }
    }
    if (ok_frames && marker == FEMU_FS_LISTEN_FILTER) {
      ok_frames = encode_listen_existence_filter_frame(&wire, arena, tid, dcnt);
    }
    if (ok_frames) {
      ok_frames = encode_listen_target_change_frame(
          &wire, arena, 3U /* CURRENT */, &tid, 1U, false, 0U, NULL, current_token, true, read_ts);
    }
    if (ok_frames) {
      ok_frames = encode_listen_target_change_frame(
          &wire, arena, 0U /* NO_CHANGE */, NULL, 0U, false, 0U, NULL, global_token, true, read_ts);
    }
    if (once && ok_frames) {
      listen_target_clear(slot);
      ok_frames = encode_listen_target_change_frame(
          &wire, arena, 2U /* REMOVE */, &tid, 1U, false, 0U, NULL, femu_slice_from_bytes(NULL, 0U), false, read_ts);
    }
    if (!ok_frames || !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      listen_target_clear(slot);
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* Heartbeat / labels-only `ListenRequest` */
  if (!sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "Out of memory";
    return true;
  }
  *out_grpc_status = FEMU_GRPC_OK;
  *out_grpc_msg = "";
  return true;
}

bool femu_services_listen_stream_sync(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint32_t *out_grpc_status,
                                      const char **out_grpc_msg,
                                      uint8_t **out_framed_heap,
                                      size_t *out_framed_len) {
  return femu_services_listen_stream_sync_to(svc, ls, now, arena, out_grpc_status, out_grpc_msg,
                                             out_framed_heap, out_framed_len, NULL);
}

/* A zero slot ends a probe. In linear mode the position is the old row itself. */
static size_t listen_find_old(const listen_doc_snap_t *view, size_t count, const listen_doc_snap_t *doc,
                              const size_t *slots, size_t cap, size_t *position) {
  femu_slice_t key = femu_slice_from_bytes((const uint8_t *)doc->doc_name, doc->doc_name_len);
  size_t pos = slots ? femu_crc32c(key) & (cap - 1U) : 0U;
  for (;;) {
    *position = pos;
    if (slots && !slots[pos]) return count;
    size_t oi = slots ? slots[pos] - 1U : pos;
    if (oi == count) return count;
    uint32_t name = femu_fs_listen_match(true, view[oi].doc_name_len, key.len);
    if (name == FEMU_FS_LISTEN_EMPTY || (name == FEMU_FS_LISTEN_COMPARE &&
        !memcmp(view[oi].doc_name, key.ptr, key.len))) return oi;
    pos = slots ? (pos + 1U) & (cap - 1U) : pos + 1U;
  }
}

/* The trailing bytes record membership. Duplicates require the original first-match and removal scans. */
static size_t *listen_index_old(const listen_target_t *t, const listen_doc_snap_t *rows, size_t incoming,
                                bool *same_order, size_t *capacity, uint8_t **matched) {
  const listen_doc_snap_t *view = t->view;
  size_t count = t->view_count;
  /* A documents target may repeat names. Only query rows are known to be unique. */
  *same_order = !t->is_docs_target && incoming == count;
  for (size_t i = 0; *same_order && i < count; i++) {
    *same_order = view[i].doc_name_len == rows[i].doc_name_len &&
                  (!rows[i].doc_name_len || !memcmp(view[i].doc_name, rows[i].doc_name, rows[i].doc_name_len));
  }
  if (*same_order) return NULL;
  uint64_t need = femu_fs_listen_capacity(count, incoming);
  if (!need || need > (SIZE_MAX - count) / sizeof(size_t)) return NULL;
  size_t cap = (size_t)need;
  size_t *slots = calloc(1U, cap * sizeof(*slots) + count);
  if (!slots) return NULL;
  for (size_t i = 0; i < count; i++) {
    size_t pos;
    if (listen_find_old(view, count, &view[i], slots, cap, &pos) != count) {
      free(slots);
      return NULL;
    }
    slots[pos] = i + 1U;
  }
  *capacity = cap;
  *matched = (uint8_t *)(slots + cap);
  return slots;
}

bool femu_services_listen_stream_sync_to(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint32_t *out_grpc_status,
                                      const char **out_grpc_msg,
                                      uint8_t **out_framed_heap,
                                      size_t *out_framed_len,
                                      const femu_listen_sink_t *sink) {
  *out_framed_heap = NULL;
  *out_framed_len = 0U;
  if (svc == NULL || ls == NULL) return false;
  s_fs_map_detail = NULL;
  s_fs_decode_detail = NULL;
  svc->fs_err_detail = NULL;
  if (!ls->bound_db) {
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }
  if (!femu_tx_incarnation_matches(ls->incarnation, svc->stream_epoch)) {
    *out_grpc_status = FEMU_GRPC_ABORTED;
    *out_grpc_msg = "the session was reset";
    return true;
  }
  if (!ls->has_opened_at) {
    ls->opened_at = now;
    ls->has_opened_at = true;
  }
  if (femu_services_listen_stream_deadline_reached(svc, ls, now)) {
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "the stream reached its one-hour lifetime";
    return true;
  }

  femu_slice_t auth_sl = ls->auth_hdr != NULL
                             ? femu_slice_from_bytes((const uint8_t *)ls->auth_hdr, ls->auth_hdr_len)
                             : femu_slice_from_bytes(NULL, 0U);
  femu_cel_auth_t auth;
  memset(&auth, 0, sizeof(auth));
  bool admin_bypass = false;
  if (svc->rules_disabled) {
    admin_bypass = true;
    ls->is_end_user = false;
  } else {
    femu_svc_err_t auth_err = FEMU_SVC_OK;
    if (!fs_extract_bearer(svc, auth_sl, femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len), now,
                           arena, &auth, &admin_bypass, &auth_err, false, NULL)) {
      *out_grpc_status = svc_err_to_grpc_code(svc, auth_err, out_grpc_msg);
      return true;
    }
    ls->is_end_user = femu_listen_is_end_user_grpc(ls->webchannel, auth.present, admin_bypass);
    if (femu_services_listen_stream_deadline_reached(svc, ls, now)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "the stream reached its one-hour lifetime";
      return true;
    }
  }

  femu_i128_t read_ns;
  uint64_t snapshot_version;
  femu_svc_err_t clock_error = listen_snapshot(svc, ls, now, &snapshot_version, &read_ns);
  if (clock_error != FEMU_SVC_OK) {
    *out_grpc_status = svc_err_to_grpc_code(svc, clock_error, out_grpc_msg);
    return true;
  }
  bool replaced = false;
  for (size_t i = 0U; i < ls->target_capacity; i++) {
    if (ls->targets[i].replay) replaced = true;
  }
  if (femu_listen_skip_refresh(ls->webchannel, replaced, ls->wc_seen_version, snapshot_version)) {
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }
  femu_timestamp_t read_ts = femu_services_i128_to_ts(read_ns);
  uint8_t rtok_buf[16];
  femu_tx_pack_u64_be(rtok_buf, snapshot_version);
  memcpy(rtok_buf + 8U, ls->wc_database_tag, 8U);
  uint32_t ids[FEMU_MAX_LISTEN_TARGETS] = {0};
  uint32_t slots[FEMU_MAX_LISTEN_TARGETS] = {0};
  size_t count = 0U;
  for (uint32_t i = 0U; i < ls->target_capacity; i++) {
    if (!ls->targets[i].active) continue;
    (void)femu_wc_insert_target(ids, slots, count, (uint32_t)ls->targets[i].target_id, i);
    count++;
  }
  if (!femu_fs_listen_shared_token(ls->webchannel, count)) {
    memcpy(rtok_buf + 8U, ls->targets[slots[0]].target_tag8, 8U);
  }
  if (count && fs_grpc_fault(svc, femu_slice_from_cstr(ls->project_id), "firestore.read",
                             ls->webchannel, &now, out_grpc_status, out_grpc_msg)) return true;
  femu_slice_t rtok = femu_slice_from_bytes(rtok_buf, 16U);

  svc_buf_t wire;
  sbuf_init(&wire, NULL, 128U);
  wire.listen_sink = sink;
  bool emitted_any = false;
  bool has_targets = false;

  for (size_t i = 0U; i < count; i++) {
    listen_target_t *t = &ls->targets[slots[i]];
    if (!t->replay) continue;
    if (!encode_listen_target_change_frame(&wire, arena, 4U /* RESET */, &t->target_id, 1U, false, 0U, NULL,
                                            (femu_slice_t){0}, false, read_ts)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    listen_free_view(t->view, t->view_count);
    t->view = NULL;
    t->view_count = 0U;
    emitted_any = true;
  }

  for (size_t i = 0U; i < count; i++) {
    listen_target_t *t = &ls->targets[slots[i]];

    femu_fs_doc_t *new_docs = NULL;
    listen_doc_snap_t *new_snaps = NULL;
    size_t new_cnt = 0U;
    femu_svc_err_t verr = eval_listen_target_view(
        svc, ls, t, &auth, admin_bypass, now, arena, &new_docs, &new_snaps, &new_cnt);
    if (verr == FEMU_SVC_ERR_OOM) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    if (verr != FEMU_SVC_OK) {
      int32_t tid = t->target_id;
      const char *cmsg = NULL;
      uint32_t ccode = svc_err_to_grpc_code(svc, verr, &cmsg);
      listen_target_clear(t);
      if (!encode_listen_target_change_frame(&wire,
                                             arena,
                                             2U /* REMOVE */,
                                             &tid,
                                             1U,
                                             true,
                                             ccode,
                                             cmsg,
                                             femu_slice_from_bytes(NULL, 0U),
                                             false,
                                             read_ts)) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      emitted_any = true;
      continue;
    }

    has_targets = true;
    int32_t tid = t->target_id;
    size_t old_cnt = t->view_count, cap = 0U;
    bool same_order;
    uint8_t *matched = NULL;
    size_t *slots = listen_index_old(t, new_snaps, new_cnt, &same_order, &cap, &matched);

    /* 1. Emit changes in new query order, independently of hash bucket order. */
    for (size_t ni = 0U; ni < new_cnt; ni++) {
      size_t pos;
      size_t oi = same_order ? ni : listen_find_old(t->view, old_cnt, &new_snaps[ni], slots, cap, &pos);
      if (matched && oi < old_cnt) matched[oi] = 1U;
      bool unchanged = false;
      if (oi < old_cnt) {
        uint32_t value = femu_fs_listen_match(true, t->view[oi].raw_val_len, new_snaps[ni].raw_val_len);
        unchanged = value == FEMU_FS_LISTEN_EMPTY || (value == FEMU_FS_LISTEN_COMPARE &&
            memcmp(t->view[oi].raw_val, new_snaps[ni].raw_val, new_snaps[ni].raw_val_len) == 0);
      }
      if (!unchanged) {
        if (!encode_listen_doc_change_frame(&wire, arena, &new_docs[ni], &tid, 1U, NULL, 0U)) {
          free(slots);
          listen_free_view(new_snaps, new_cnt);
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
          return true;
        }
        emitted_any = true;
      }
    }

    /* 2. Emit `DocumentChange(removed_target_ids=[tid])` if doc left query filter, or `DocumentDelete` if deleted */
    for (size_t oi = 0U; !same_order && oi < old_cnt; oi++) {
      bool still_in_target = matched && matched[oi];
      for (size_t ni = 0U; !matched && ni < new_cnt; ni++) {
        uint32_t name = femu_fs_listen_match(true, t->view[oi].doc_name_len, new_snaps[ni].doc_name_len);
        if (name == FEMU_FS_LISTEN_EMPTY || (name == FEMU_FS_LISTEN_COMPARE &&
            memcmp(t->view[oi].doc_name, new_snaps[ni].doc_name, new_snaps[ni].doc_name_len) == 0)) {
          still_in_target = true;
          break;
        }
      }
      if (!still_in_target) {
        femu_slice_t odn = femu_slice_from_bytes(
            (const uint8_t *)t->view[oi].doc_name, t->view[oi].doc_name_len);
        bool exists_in_db = false;
        femu_fs_doc_t cur_doc;
        if (!load_stored_doc(svc->firestore_store, odn, arena, &exists_in_db, &cur_doc)) {
          free(slots);
          listen_free_view(new_snaps, new_cnt);
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
          return true;
        }
        bool ok_rem = false;
        if (!exists_in_db) {
          ok_rem = encode_listen_doc_delete_frame(&wire, arena, odn, tid, read_ts);
        } else {
          /* Check whether Security Rules still permit the listener to view `cur_doc`.
           * If read access was revoked (e.g. `public: true -> false`), emit `DocumentRemove`
           * (field 6, path + `removed_target_ids` only) so private fields are NEVER leaked! */
          femu_doc_path_view_t dvw;
          bool parsed = femu_firestore_parse_document_path(odn, &dvw) == FEMU_PATH_OK;
          femu_slice_t ldb = parsed ? dvw.database_id : femu_slice_from_cstr("(default)");
          bool can_read_cur =
              admin_bypass || (parsed && femu_services_firestore_ruleset(svc, dvw.project_id, ldb) == NULL &&
                               !fs_unruled_refuses(svc, dvw.project_id, ldb));
          if (!can_read_cur && parsed) {
            femu_cel_method_t mth = t->is_docs_target ? FEMU_CEL_METHOD_GET : FEMU_CEL_METHOD_LIST;
            /* A query target is judged as its `list` was: with the nine-key `request.query` of the
             * target's query, not `limit` / `offset` alone. */
            femu_cel_val_t request_query;
            if (!t->is_docs_target && !build_request_query_value(dvw.database_id, &t->sq, arena, &request_query)) {
              free(slots);
              listen_free_view(new_snaps, new_cnt);
              sbuf_free(&wire);
              *out_grpc_status = FEMU_GRPC_INTERNAL;
              *out_grpc_msg = "Out of memory";
              return true;
            }
            bool has_limit, has_offset;
            int64_t limit, offset;
            femu_fs_listen_query_context(t->is_docs_target, t->sq.has_limit, t->sq.limit, t->sq.offset,
                                         &has_limit, &limit, &has_offset, &offset);
            can_read_cur = (check_firestore_rules_query(svc,
                                                        &dvw,
                                                        mth,
                                                        &auth,
                                                        false,
                                                        now,
                                                        &cur_doc.fields_map,
                                                        false,
                                                        NULL,
                                                        has_limit,
                                                        limit,
                                                        has_offset,
                                                        offset,
                                                        NULL,
                                                        NULL,
                                                        FEMU_CEL_DOC_READS_SINGLE,
                                                        NULL,
                                                        false,
                                                        t->is_docs_target ? NULL : &request_query, NULL,
                                                        arena) == FEMU_SVC_OK);
          }
          uint32_t departure = femu_fs_listen_departure(can_read_cur, t->is_docs_target, t->sq.select_present, t->sq.select_mask.count);
          if (departure == FEMU_FS_LISTEN_REMOVE) {
            ok_rem = encode_listen_doc_remove_frame(&wire, arena, odn, tid, read_ts);
          } else {
            if (departure == FEMU_FS_LISTEN_PROJECT) {
              femu_value_t pmap;
              uint32_t proj = femu_fs_query_projection(t->sq.select_present, t->sq.select_mask.count);
              if (!apply_query_projection(&t->sq, proj, &cur_doc.fields_map, arena, &pmap)) {
                free(slots);
                listen_free_view(new_snaps, new_cnt);
                sbuf_free(&wire);
                *out_grpc_status = FEMU_GRPC_INTERNAL;
                *out_grpc_msg = "Out of memory";
                return true;
              }
              cur_doc.fields_map = pmap;
            }
            ok_rem = encode_listen_doc_change_frame(&wire, arena, &cur_doc, NULL, 0U, &tid, 1U);
          }
        }
        if (!ok_rem) {
          free(slots);
          listen_free_view(new_snaps, new_cnt);
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
          return true;
        }
        emitted_any = true;
      }
    }

    free(slots);
    listen_free_view(t->view, t->view_count);
    t->view = new_snaps;
    t->view_count = new_cnt;
    if (t->replay) {
      uint8_t token[WC_TOKEN_BYTES], own[16];
      femu_tx_pack_u64_be(own, snapshot_version);
      memcpy(own + 8U, t->target_tag8, 8U);
      femu_slice_t current = femu_slice_from_bytes(own, sizeof(own));
      if (ls->webchannel) {
        const uint8_t *scope = svc->profile.kind == FEMU_PROFILE_STRICT ? ls->wc_database_tag : t->target_tag8;
        if (!wc_listen_token_issue(svc, snapshot_version, scope, read_ts, token)) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Could not issue Listen token";
          return true;
        }
        current = femu_slice_from_bytes(token, sizeof(token));
      }
      if (!encode_listen_target_change_frame(&wire, arena, 3U /* CURRENT */, &tid, 1U, false, 0U, NULL, current, true, read_ts)) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      t->replay = false;
    }
  }

  if (femu_wc_refresh_boundary(ls->webchannel, has_targets, emitted_any)) {
    uint8_t wc_global_buf[WC_TOKEN_BYTES];
    if (ls->webchannel) {
      if (!wc_listen_token_issue(svc, snapshot_version, ls->wc_database_tag, read_ts, wc_global_buf)) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Could not issue Listen token";
        return true;
      }
      rtok = femu_slice_from_bytes(wc_global_buf, sizeof(wc_global_buf));
    }
    if (!encode_listen_target_change_frame(
            &wire, arena, 0U /* NO_CHANGE */, NULL, 0U, false, 0U, NULL, rtok, true, read_ts)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
  }

  if (!sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "Out of memory";
    return true;
  }
  if (ls->webchannel) ls->wc_seen_version = snapshot_version;
  *out_grpc_status = FEMU_GRPC_OK;
  *out_grpc_msg = "";
  return true;
}

#include "femu_fs_wc_policy.h"

_Static_assert(FEMU_JSON_STRING == 4, "The WebChannel request policy uses the JSON string kind");

static bool wc_listen_known_keys(const femu_json_val_t *object, const char *const *known, size_t count) {
  /* Read the array once. CBMC 6.11 can lose a member pointer when the loop indexes through the JSON union. */
  const femu_json_member_t *members = object->u.object_val.members;
  size_t n = object->u.object_val.count;
  for (size_t i = 0U; i < n; i++) {
    femu_slice_t key = members[i].key;
    size_t k = 0U;
    for (; k < count && !femu_slice_eq(key, femu_slice_from_cstr(known[k])); k++) {}
    if (k == count) return false;
  }
  return true;
}

static bool wc_listen_int32(const femu_json_val_t *value, int64_t *id) {
  bool present;
  return fs_json_query_count(value, &present, id) && femu_fs_int32_ok(*id);
}

/* The SDK sends an explicit ascending name order for a plain collection subscription. */
static bool wc_listen_message(svc_buf_t *out, uint32_t field, const svc_buf_t *message) {
  return !message->oom && sbuf_put_tag_len(out, field, message->len) && sbuf_put(out, message->buf, message->len);
}

/* Preserve absent operands and unknown enum numbers until the stream has admitted the target ID. */
static const char *wc_listen_filter(svc_buf_t *out, uint32_t tag, const femu_json_val_t *node, unsigned depth) {
  if (depth > FEMU_FS_FILTER_MAX_DEPTH || node->kind != FEMU_JSON_OBJECT || node->u.object_val.count > 1U) return kFsPayloadInvalid;
  const femu_json_val_t *composite = fs_jget(node, "compositeFilter");
  if (composite) {
    int64_t op = 0;
    const char *error = fs_rq_enum_number(fs_jget(composite, "op"), &kFsCompositeOperator,
                                          "unknown composite filter operator", kFsPayloadInvalid, false, false, &op);
    if (error) return error;
    const femu_json_val_t *children = fs_jget(composite, "filters");
    if ((op != 1 && op != 2) || !children || children->kind != FEMU_JSON_ARRAY || !children->u.array_val.count)
      return kFsPayloadInvalid;
    svc_buf_t body, wrapper;
    sbuf_init(&body, out->arena, 0U);
    sbuf_init(&wrapper, out->arena, 0U);
    bool ok = sbuf_put_byte(&body, 8U) && sbuf_put_varint(&body, (uint64_t)op);
    for (size_t i = 0; ok && !error && i < children->u.array_val.count; ++i)
      error = wc_listen_filter(&body, 2U, &children->u.array_val.items[i], depth + 1U);
    ok = ok && !error && wc_listen_message(&wrapper, 1U, &body) && wc_listen_message(out, tag, &wrapper);
    sbuf_free(&wrapper);
    sbuf_free(&body);
    return error ? error : ok ? NULL : kFsQueryOom;
  }
  const femu_json_val_t *operand = fs_jget(node, "fieldFilter");
  bool unary = !operand;
  if (unary) operand = fs_jget(node, "unaryFilter");
  if (!operand) return sbuf_put_tag_len(out, tag, 0U) ? NULL : kFsQueryOom;
  fs_rq_simple_filter_t decoded;
  const char *error = unary ? fs_rq_unary_filter(operand, false, &decoded)
                            : fs_rq_field_filter(operand, false, out->arena, &decoded);
  if (error) return error;
  svc_buf_t field, item, where;
  sbuf_init(&field, out->arena, 0U);
  sbuf_init(&item, out->arena, 0U);
  sbuf_init(&where, out->arena, 0U);
  uint32_t path_field, filter_field;
  uint8_t op_tag;
  femu_fs_wc_filter_tags(unary, &path_field, &op_tag, &filter_field);
  bool ok = true;
  if (decoded.path) {
    femu_slice_t path = decoded.path->u.str_val;
    ok = sbuf_put_tag_len(&item, 2U, path.len) && sbuf_put(&item, path.ptr, path.len) &&
         wc_listen_message(&field, path_field, &item);
  }
  ok = ok && sbuf_put_byte(&field, op_tag) && sbuf_put_varint(&field, (uint64_t)decoded.op);
  if (ok && decoded.has_value) {
    item.len = 0U;
    ok = encode_pb_value_mode(&item, &decoded.value, 0U, false) && wc_listen_message(&field, 3U, &item);
  }
  ok = ok && wc_listen_message(&where, filter_field, &field) && wc_listen_message(out, tag, &where);
  sbuf_free(&where);
  sbuf_free(&item);
  sbuf_free(&field);
  return ok ? NULL : kFsQueryOom;
}

/* Keep selector presence on the wire. The stream must decide parent and cardinality errors after ID admission. */
static uint32_t wc_listen_query_target(const femu_json_val_t *query, svc_buf_t *target, const char **error) {
  static const char *const keys[] = {"parent", "structuredQuery"};
  static const char *const clauses[] = {"select", "from", "orderBy", "where", "startAt", "endAt", "offset", "limit"};
  if (query->kind != FEMU_JSON_OBJECT) {
    *error = "query must be an object";
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  if (!wc_listen_known_keys(query, keys, sizeof(keys) / sizeof(keys[0]))) {
    *error = kFsPayloadInvalid;
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  const femu_json_val_t *parent = fs_jget(query, "parent");
  const femu_json_val_t *sq = fs_jget(query, "structuredQuery");
  if (!fs_jnull(parent) && parent->kind != FEMU_JSON_STRING) {
    *error = "query.parent must be a string";
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  const femu_json_val_t *from = fs_jget(sq, "from"), *orders = fs_jget(sq, "orderBy");
  const femu_json_val_t *where = fs_jget(sq, "where");
  s_fs_map_detail = NULL;
  s_fs_decode_detail = NULL;
  if (!fs_jnull(sq)) {
    if (sq->kind == FEMU_JSON_OBJECT && !wc_listen_known_keys(sq, clauses, sizeof(clauses) / sizeof(clauses[0])))
      return FEMU_GRPC_UNIMPLEMENTED;
    *error = fs_rq_from_order_select(sq, target->arena);
    if (*error) return *error == kFsQueryOom ? FEMU_GRPC_RESOURCE_EXHAUSTED : FEMU_GRPC_INVALID_ARGUMENT;
  }
  int64_t offset;
  if (!wc_listen_int32(fs_jget(sq, "offset"), &offset)) {
    *error = "offset must be an int32";
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  const femu_json_val_t *limit = fs_jnull(sq) ? NULL : fs_jget(sq, "limit");
  int64_t count;
  bool has_limit;
  if (!fs_json_query_count(limit, &has_limit, &count) || !femu_fs_int32_ok(count)) {
    *error = "limit must be an int32";
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  svc_buf_t qt, structured, selector;
  sbuf_init(&qt, target->arena, 0U);
  sbuf_init(&structured, target->arena, 0U);
  sbuf_init(&selector, target->arena, 0U);
  if (!fs_jnull(parent)) {
    (void)sbuf_put_tag_len(&qt, 1U, parent->u.str_val.len);
    (void)sbuf_put(&qt, parent->u.str_val.ptr, parent->u.str_val.len);
  }
  bool ok = !qt.oom;
  if (!fs_jnull(from)) {
    for (size_t i = 0U; ok && i < from->u.array_val.count; i++) {
      const femu_json_val_t *item = &from->u.array_val.items[i];
      const femu_json_val_t *id = fs_jget(item, "collectionId");
      const femu_json_val_t *all = fs_jget(item, "allDescendants");
      selector.len = 0U;
      if (!fs_jnull(id)) {
        (void)sbuf_put_tag_len(&selector, 2U, id->u.str_val.len);
        (void)sbuf_put(&selector, id->u.str_val.ptr, id->u.str_val.len);
      }
      if (!fs_jnull(all) && all->u.bool_val) {
        (void)sbuf_put_byte(&selector, 24U);
        (void)sbuf_put_byte(&selector, 1U);
      }
      ok = wc_listen_message(&structured, 2U, &selector);
    }
  }
  if (ok && !fs_jnull(where)) {
    *error = wc_listen_filter(&structured, 3U, where, 0U);
    ok = !*error;
  }
  if (!fs_jnull(orders)) {
    svc_buf_t order;
    sbuf_init(&order, target->arena, 0U);
    for (size_t i = 0; ok && i < orders->u.array_val.count; i++) {
      const femu_json_val_t *item = &orders->u.array_val.items[i];
      const femu_json_val_t *direction = fs_jget(item, "direction");
      const femu_json_val_t *field = fs_jget(item, "field");
      order.len = selector.len = 0U;
      if (!fs_jnull(field)) {
        const femu_json_val_t *path = fs_jget(field, "fieldPath");
        if (!fs_jnull(path)) {
          (void)sbuf_put_tag_len(&selector, 2U, path->u.str_val.len);
          (void)sbuf_put(&selector, path->u.str_val.ptr, path->u.str_val.len);
        }
        ok = wc_listen_message(&order, 1U, &selector);
      }
      bool numeric = !fs_jnull(direction) && direction->kind == FEMU_JSON_INT64;
      bool named = !numeric && !fs_jnull(direction) && femu_slice_eq(direction->u.str_val, femu_slice_from_cstr("DESCENDING"));
      uint8_t order_code = femu_fs_wc_direction(numeric, numeric ? direction->u.int64_val : 0LL, named);
      ok = ok && sbuf_put_byte(&order, 16U) && sbuf_put_byte(&order, order_code) &&
           wc_listen_message(&structured, 4U, &order);
    }
    sbuf_free(&order);
  }
  if (ok && has_limit) {
    selector.len = 0U;
    ok = sbuf_put_byte(&selector, 8U) && sbuf_put_varint(&selector, femu_fs_listen_varint((int32_t)count)) &&
         wc_listen_message(&structured, 5U, &selector);
  }
  if (ok && offset) ok = sbuf_put_byte(&structured, 48U) && sbuf_put_varint(&structured, femu_fs_listen_varint((int32_t)offset));
  const femu_json_val_t *select = fs_jget(sq, "select");
  if (ok && !fs_jnull(select)) {
    const femu_json_val_t *fields = fs_jget(select, "fields");
    svc_buf_t projection;
    sbuf_init(&projection, target->arena, 0U);
    for (size_t i = 0; ok && !fs_jnull(fields) && i < fields->u.array_val.count; ++i) {
      const femu_json_val_t *path = fs_jget(&fields->u.array_val.items[i], "fieldPath");
      selector.len = 0U;
      ok = path && sbuf_put_tag_len(&selector, 2U, path->u.str_val.len) &&
           sbuf_put(&selector, path->u.str_val.ptr, path->u.str_val.len) && wc_listen_message(&projection, 2U, &selector);
    }
    ok = ok && wc_listen_message(&structured, 1U, &projection);
    sbuf_free(&projection);
  }
  for (uint32_t tag = 7U; ok && tag <= 8U; ++tag) {
    const femu_json_val_t *cursor = fs_jget(sq, tag == 7U ? "startAt" : "endAt");
    if (fs_jnull(cursor)) continue;
    const femu_json_val_t *values = fs_jget(cursor, "values"), *before = fs_jget(cursor, "before");
    uint32_t shape = femu_fs_query_items(cursor->kind, true, values ? values->kind : FEMU_FS_Q_MISSING);
    if (shape == FEMU_FS_Q_BAD_OUTER) *error = "cursor must be an object";
    else if (shape == FEMU_FS_Q_BAD_INNER) *error = "cursor.values must be an array";
    else if (!fs_jnull(before) && before->kind != FEMU_JSON_BOOL) *error = "cursor.before must be a boolean";
    if (*error) {
      ok = false;
      break;
    }
    svc_buf_t body;
    sbuf_init(&body, target->arena, 0U);
    for (size_t i = 0; ok && !fs_jnull(values) && i < values->u.array_val.count; ++i) {
      femu_value_t value;
      selector.len = 0U;
      *error = fs_rq_decode_value(&values->u.array_val.items[i], target->arena, &value);
      ok = !*error && encode_pb_value_mode(&selector, &value, 0U, false) && wc_listen_message(&body, 1U, &selector);
    }
    if (ok && !fs_jnull(before) && before->u.bool_val) ok = sbuf_put_byte(&body, 16U) && sbuf_put_byte(&body, 1U);
    ok = ok && wc_listen_message(&structured, tag, &body);
    sbuf_free(&body);
  }
  if (ok && !fs_jnull(sq)) ok = wc_listen_message(&qt, 2U, &structured);
  if (ok) ok = wc_listen_message(target, 2U, &qt);
  sbuf_free(&selector);
  sbuf_free(&structured);
  sbuf_free(&qt);
  if (*error == kFsQueryJsonRefused) *error = s_fs_map_detail;
  if (*error && *error != kFsQueryOom) return FEMU_GRPC_INVALID_ARGUMENT;
  return ok ? FEMU_GRPC_OK : FEMU_GRPC_RESOURCE_EXHAUSTED;
}

static uint32_t wc_listen_add_target(const femu_json_val_t *add, femu_arena_t *arena, svc_buf_t *target,
                                     const char **request_error) {
  if (add->kind != FEMU_JSON_OBJECT) return FEMU_GRPC_INVALID_ARGUMENT;
  static const char *const keys[] = {"documents", "targetId", "resumeToken", "query", "readTime", "once", "expectedCount"};
  if (!wc_listen_known_keys(add, keys, sizeof(keys) / sizeof(keys[0]))) return FEMU_GRPC_INVALID_ARGUMENT;
  const femu_json_val_t *doc = femu_json_object_get(add, femu_slice_from_cstr("documents"));
  const femu_json_val_t *query = femu_json_object_get(add, femu_slice_from_cstr("query"));
  uint32_t type = femu_fs_wc_target(!fs_jnull(doc), !fs_jnull(query));
  if (type == FEMU_FS_WC_CONFLICT) {
    *request_error = kFsPayloadInvalid;
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  if (type == FEMU_FS_WC_QUERY) {
    uint32_t status = wc_listen_query_target(query, target, request_error);
    if (status != FEMU_GRPC_OK) return status;
  }
  const femu_json_val_t *once = fs_jget(add, "once"), *time = fs_jget(add, "readTime");
  if (!fs_jnull(once) && once->kind != FEMU_JSON_BOOL) return FEMU_GRPC_INVALID_ARGUMENT;
  femu_i128_t instant;
  if (!fs_jnull(time) && (!fs_jnull(fs_jget(add, "resumeToken")) || time->kind != FEMU_JSON_STRING ||
                          femu_parse_rfc3339(time->u.str_val, &instant, NULL) != FEMU_CLOCK_OK))
    return FEMU_GRPC_INVALID_ARGUMENT;
  const femu_json_val_t *id = femu_json_object_get(add, femu_slice_from_cstr("targetId"));
  const femu_json_val_t *list = NULL;
  if (type == FEMU_FS_WC_DOCUMENTS) {
    bool object = doc->kind == FEMU_JSON_OBJECT;
    list = object ? femu_json_object_get(doc, femu_slice_from_cstr("documents")) : NULL;
    bool array = list && list->kind == FEMU_JSON_ARRAY;
    size_t count = array ? list->u.array_val.count : 0U;
    bool string = true;
    for (size_t i = 0; i < count; ++i)
      if (list->u.array_val.items[i].kind != FEMU_JSON_STRING) string = false;
    uint32_t status = femu_fs_wc_documents(object, object ? doc->u.object_val.count : 0U, array, count, string);
    if (status != FEMU_GRPC_OK) return status;
  }
  const femu_json_val_t *token = femu_json_object_get(add, femu_slice_from_cstr("resumeToken"));
  femu_slice_t raw_token = {0};
  bool has_token = token && token->kind != FEMU_JSON_NULL;
  if (has_token) {
    if (token->kind != FEMU_JSON_STRING) return FEMU_GRPC_INVALID_ARGUMENT;
    femu_crypto_err_t error = fs_json_bytes_decode(token->u.str_val, arena, &raw_token);
    uint32_t status = femu_fs_wc_decode(error == FEMU_CRYPTO_OK, error == FEMU_CRYPTO_ERR_OOM);
    if (status != FEMU_GRPC_OK) return status;
  }
  int64_t target_id;
  if (!wc_listen_int32(id, &target_id)) {
    *request_error = "targetId must be an int32";
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  int64_t expected_count;
  bool has_expected_count;
  if (!fs_json_query_count(fs_jget(add, "expectedCount"), &has_expected_count, &expected_count) ||
      !femu_fs_int32_ok(expected_count)) {
    *request_error = "expectedCount must be an int32";
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  bool ok = sbuf_put_byte(target, 40U) && sbuf_put_varint(target, femu_fs_listen_varint((int32_t)target_id));
  if (ok && type == FEMU_FS_WC_DOCUMENTS) {
    svc_buf_t documents;
    sbuf_init(&documents, arena, 128U);
    for (size_t i = 0; ok && i < list->u.array_val.count; ++i) {
      femu_slice_t name = list->u.array_val.items[i].u.str_val;
      ok = sbuf_put_tag_len(&documents, 2U, name.len) && sbuf_put(&documents, name.ptr, name.len);
    }
    ok = ok && wc_listen_message(target, 3U, &documents);
    sbuf_free(&documents);
  }
  if (ok && has_token)
    ok = sbuf_put_tag_len(target, 4U, raw_token.len) && sbuf_put(target, raw_token.ptr, raw_token.len);
  if (ok && !fs_jnull(once) && once->u.bool_val) ok = sbuf_put_byte(target, 48U) && sbuf_put_byte(target, 1U);
  if (ok && !fs_jnull(time)) ok = encode_pb_timestamp_msg(target, 11U, femu_services_i128_to_ts(instant));
  if (ok && has_expected_count) {
    svc_buf_t wrapper;
    sbuf_init(&wrapper, arena, 0U);
    ok = sbuf_put_byte(&wrapper, 8U) && sbuf_put_varint(&wrapper, femu_fs_listen_varint((int32_t)expected_count)) &&
         wc_listen_message(target, 12U, &wrapper);
    sbuf_free(&wrapper);
  }
  return ok ? FEMU_GRPC_OK : FEMU_GRPC_RESOURCE_EXHAUSTED;
}

/* WebChannel carries the ProtoJSON form of a ListenRequest. Share the existing
 * protobuf stream and reject target or resume features this adapter cannot serve. */
uint32_t femu_services_wc_listen_request(femu_slice_t json, femu_arena_t *arena, femu_slice_t *out, femu_slice_t *project,
                                          const char **request_error) {
  *request_error = NULL;
  femu_json_val_t root;
  femu_json_err_t error = femu_json_parse(json, arena, &root);
  uint32_t decoded = femu_fs_wc_decode(error == FEMU_JSON_OK && root.kind == FEMU_JSON_OBJECT, error == FEMU_JSON_ERR_OOM);
  if (decoded != FEMU_GRPC_OK) return decoded;
  static const char *const keys[] = {"database", "addTarget", "removeTarget", "labels", "requestOptions"};
  if (!wc_listen_known_keys(&root, keys, sizeof(keys) / sizeof(keys[0]))) return FEMU_GRPC_INVALID_ARGUMENT;
  if (fs_jget(&root, "requestOptions")) return FEMU_GRPC_UNIMPLEMENTED;
  const femu_json_val_t *labels = fs_jget(&root, "labels");
  if (labels) {
    if (labels->kind != FEMU_JSON_OBJECT) return FEMU_GRPC_INVALID_ARGUMENT;
    for (size_t i = 0; i < labels->u.object_val.count; ++i)
      if (labels->u.object_val.members[i].value->kind != FEMU_JSON_STRING) return FEMU_GRPC_INVALID_ARGUMENT;
  }
  const femu_json_val_t *db = femu_json_object_get(&root, femu_slice_from_cstr("database"));
  const femu_json_val_t *add = femu_json_object_get(&root, femu_slice_from_cstr("addTarget"));
  const femu_json_val_t *rem = femu_json_object_get(&root, femu_slice_from_cstr("removeTarget"));
  uint32_t arm = femu_fs_wc_request(db != NULL, db ? db->kind : FEMU_JSON_NULL, add != NULL, rem != NULL);
  if (!arm) return FEMU_GRPC_INVALID_ARGUMENT;
  *project = femu_slice_from_bytes(NULL, 0U);
  if (db && db->u.str_val.len) {
    femu_slice_t database;
    if (!parse_database_resource_name(db->u.str_val, project, &database)) return FEMU_GRPC_INVALID_ARGUMENT;
  }

  uint32_t status = FEMU_GRPC_OK;
  svc_buf_t request;
  sbuf_init(&request, arena, 128U);
  if (db && db->u.str_val.len) {
    (void)sbuf_put_tag_len(&request, 1U, db->u.str_val.len);
    (void)sbuf_put(&request, db->u.str_val.ptr, db->u.str_val.len);
  }
  if (arm == FEMU_FS_WC_REMOVE) {
    int64_t target_id;
    if (!wc_listen_int32(rem, &target_id)) {
      *request_error = "removeTarget must be an int32";
      status = FEMU_GRPC_INVALID_ARGUMENT;
    } else {
      (void)sbuf_put_byte(&request, 24U);
      (void)sbuf_put_varint(&request, femu_fs_listen_varint((int32_t)target_id));
    }
  } else {
    svc_buf_t target;
    sbuf_init(&target, arena, 128U);
    status = wc_listen_add_target(add, arena, &target, request_error);
    if (status == FEMU_GRPC_OK) {
      (void)sbuf_put_tag_len(&request, 2U, target.len);
      (void)sbuf_put(&request, target.buf, target.len);
    }
    sbuf_free(&target);
  }
  if (status != FEMU_GRPC_OK) {
    sbuf_free(&request);
    return status;
  }
  return sbuf_finish_arena(&request, out) ? FEMU_GRPC_OK : FEMU_GRPC_RESOURCE_EXHAUSTED;
}

static bool wc_json_int(svc_buf_t *b, int64_t value) {
  char text[32]; int n = snprintf(text, sizeof(text), "%" PRId64, value);
  size_t length = femu_fs_grpc_print_length(n, sizeof(text));
  return length != 0U && sbuf_put(b, text, length);
}

static bool wc_json_time(svc_buf_t *b, femu_slice_t pb) {
  femu_timestamp_t ts; char text[FEMU_RFC3339_MAX_BYTES];
  return pb_parse_timestamp_msg(pb, &ts) &&
    femu_format_rfc3339(femu_i128_from_sec_nanos(ts.seconds, ts.nanos), true, text, NULL) == FEMU_CLOCK_OK &&
    sbuf_put_json_str(b, femu_slice_from_cstr(text));
}

/* One unframed ListenResponse as the single-element WebChannel payload. */
bool femu_services_wc_listen_response(femu_slice_t pb, bool strict, femu_arena_t *arena, femu_slice_t *out) {
  uint32_t pos = 0U; grpc_pb_field_t field;
  if (!grpc_pb_next_field(pb, &pos, &field) ||
      !femu_fs_wc_payload(field.number, field.wire_type, pos, pb.len)) return false;
  svc_buf_t b; sbuf_init(&b, arena, 256U);
  (void)sbuf_puts(&b, "[{");
  if (field.number == 2U) {
    femu_slice_t msg = field.bytes, token = femu_slice_from_bytes(NULL, 0U), time = token, cause = token;
    uint32_t p = 0U; uint64_t type = 0U; int32_t ids[128] = {0}; size_t count = 0U;
    bool has_cause = false, has_time = false;
    while (p < msg.len) {
      grpc_pb_field_t f; if (!grpc_pb_next_field(msg, &p, &f)) goto fail;
      uint32_t member = femu_fs_grpc_target_change_field(f.number, f.wire_type);
      if (member == 1U) type = f.varint;
      else if (member == 2U) {
        if (!femu_fs_wc_append_id(ids, sizeof(ids) / sizeof(ids[0]), &count, (int32_t)femu_fs_pb_int32(f.varint))) goto fail;
      }
      else if (member == 3U) { cause = f.bytes; has_cause = true; }
      else if (member == 4U) token = f.bytes;
      else if (member == 6U) { time = f.bytes; has_time = true; }
    }
    static const char *const names[] = {"NO_CHANGE", "ADD", "REMOVE", "CURRENT", "RESET"};
    bool show_type, show_count;
    if (!femu_fs_wc_defaults(type, sizeof(names) / sizeof(names[0]), count, strict, &show_type, &show_count)) goto fail;
    (void)sbuf_puts(&b, "\"targetChange\":{");
    bool comma = false;
    if (show_type) { (void)sbuf_puts(&b, "\"targetChangeType\":"); (void)sbuf_put_json_str(&b, femu_slice_from_cstr(names[type])); comma = true; }
    if (show_count) { if (comma) (void)sbuf_put_byte(&b, ','); (void)sbuf_puts(&b, "\"targetIds\":["); for (size_t i=0; i<count; i++) { if (i) (void)sbuf_put_byte(&b, ','); (void)wc_json_int(&b, ids[i]); } (void)sbuf_put_byte(&b, ']'); comma = true; }
    if (has_cause) {
      uint32_t cp = 0U; uint64_t code = 0U; femu_slice_t message = femu_slice_from_bytes(NULL, 0U);
      while (cp < cause.len) { grpc_pb_field_t f; if (!grpc_pb_next_field(cause, &cp, &f)) goto fail; if (f.number == 1U && f.wire_type == 0U) code = f.varint; else if (f.number == 2U && f.wire_type == 2U) message = f.bytes; }
      if (comma) (void)sbuf_put_byte(&b, ',');
      (void)sbuf_puts(&b, "\"cause\":{\"code\":"); (void)wc_json_int(&b, femu_fs_pb_int32(code));
      (void)sbuf_puts(&b, ",\"message\":"); (void)sbuf_put_json_str(&b, message); (void)sbuf_put_byte(&b, '}'); comma = true;
    }
    if (token.len) { femu_slice_t encoded; if (femu_base64_std_encode(token, arena, &encoded) != FEMU_CRYPTO_OK) goto fail; if (comma) (void)sbuf_put_byte(&b, ','); (void)sbuf_puts(&b, "\"resumeToken\":"); (void)sbuf_put_json_str(&b, encoded); comma = true; }
    if (has_time) { if (comma) (void)sbuf_put_byte(&b, ','); (void)sbuf_puts(&b, "\"readTime\":"); if (!wc_json_time(&b, time)) goto fail; }
    (void)sbuf_put_byte(&b, '}');
  } else if (field.number == 3U) {
    femu_slice_t msg = field.bytes, doc = femu_slice_from_bytes(NULL, 0U); int32_t ids[128] = {0}, removed[128] = {0}; size_t count = 0U, removed_count = 0U;
    uint32_t p = 0U;
    while (p < msg.len) {
      grpc_pb_field_t f;
      if (!grpc_pb_next_field(msg, &p, &f)) goto fail;
      uint32_t member = femu_fs_grpc_document_change_field(f.number, f.wire_type);
      if (member == 1U) doc = f.bytes;
      else if (member == 5U) {
        if (!femu_fs_wc_append_id(ids, sizeof(ids) / sizeof(ids[0]), &count, (int32_t)femu_fs_pb_int32(f.varint))) goto fail;
      } else if (member == 6U) {
        if (!femu_fs_wc_append_id(removed, sizeof(removed) / sizeof(removed[0]), &removed_count, (int32_t)femu_fs_pb_int32(f.varint))) goto fail;
      }
    }
    femu_fs_doc_t d; memset(&d, 0, sizeof(d));
    if (!femu_fs_pb_to_doc_fields(doc, arena, &d.name, &d.fields_map)) goto fail;
    p = 0U; while (p < doc.len) { grpc_pb_field_t f; if (!grpc_pb_next_field(doc, &p, &f)) goto fail; if (f.number == 3U && f.wire_type == 2U && !pb_parse_timestamp_msg(f.bytes, &d.create_time)) goto fail; if (f.number == 4U && f.wire_type == 2U && !pb_parse_timestamp_msg(f.bytes, &d.update_time)) goto fail; }
    femu_slice_t json; if (!femu_fs_doc_to_json(&d, NULL, arena, &json)) goto fail;
    (void)sbuf_puts(&b, "\"documentChange\":{\"document\":"); (void)sbuf_put(&b, json.ptr, json.len);
    (void)sbuf_puts(&b, ",\"targetIds\":["); for (size_t i=0; i<count; i++) { if (i) (void)sbuf_put_byte(&b, ','); (void)wc_json_int(&b, ids[i]); } (void)sbuf_put_byte(&b, ']');
    if (removed_count > 0U || !strict) { (void)sbuf_puts(&b, ",\"removedTargetIds\":["); for (size_t i=0; i<removed_count; i++) { if (i) (void)sbuf_put_byte(&b, ','); (void)wc_json_int(&b, removed[i]); } (void)sbuf_put_byte(&b, ']'); }
    (void)sbuf_put_byte(&b, '}');
  } else if (field.number == 4U || field.number == 6U) {
    femu_slice_t msg = field.bytes, doc = femu_slice_from_bytes(NULL, 0U), time = doc;
    int32_t ids[128] = {0}; size_t count = 0U; uint32_t p = 0U; bool has_time = false;
    while (p < msg.len) {
      grpc_pb_field_t f; if (!grpc_pb_next_field(msg, &p, &f)) goto fail;
      uint32_t member = femu_fs_grpc_removal_field(f.number, f.wire_type, field.number == 4U);
      if (member == 1U) doc = f.bytes;
      else if (member == 4U) { time = f.bytes; has_time = true; }
      else if (member != 0U) {
        if (!femu_fs_wc_append_id(ids, sizeof(ids) / sizeof(ids[0]), &count, (int32_t)femu_fs_pb_int32(f.varint))) goto fail;
      }
    }
    if (!doc.len) goto fail;
    (void)sbuf_puts(&b, field.number == 4U ? "\"documentDelete\":{\"document\":" : "\"documentRemove\":{\"document\":");
    (void)sbuf_put_json_str(&b, doc);
    if (field.number == 4U) { (void)sbuf_puts(&b, ",\"readTime\":"); if (has_time) { if (!wc_json_time(&b, time)) goto fail; } else (void)sbuf_puts(&b, "null"); }
    (void)sbuf_puts(&b, ",\"removedTargetIds\":["); for (size_t i=0; i<count; i++) { if (i) (void)sbuf_put_byte(&b, ','); (void)wc_json_int(&b, ids[i]); } (void)sbuf_put_byte(&b, ']');
    if (field.number == 6U) { (void)sbuf_puts(&b, ",\"readTime\":"); if (has_time) { if (!wc_json_time(&b, time)) goto fail; } else (void)sbuf_puts(&b, "null"); }
    (void)sbuf_put_byte(&b, '}');
  } else if (field.number == 5U) {
    uint32_t p = 0U; uint64_t id = 0U, count = 0U;
    while (p < field.bytes.len) { grpc_pb_field_t f; if (!grpc_pb_next_field(field.bytes, &p, &f)) goto fail; if (f.wire_type == 0U && f.number == 1U) id = f.varint; if (f.wire_type == 0U && f.number == 2U) count = f.varint; }
    (void)sbuf_puts(&b, "\"filter\":{\"targetId\":"); (void)wc_json_int(&b, femu_fs_pb_int32(id));
    (void)sbuf_puts(&b, ",\"count\":"); (void)wc_json_int(&b, femu_fs_pb_int32(count)); (void)sbuf_put_byte(&b, '}');
  } else goto fail;
  (void)sbuf_puts(&b, "}]");
  return sbuf_finish_arena(&b, out);
fail:
  sbuf_free(&b); return false;
}

size_t femu_services_active_listeners(const femu_services_t *svc, femu_slice_t project) {
  size_t count = 0;
  for (const femu_grpc_listen_stream_t *ls = svc->listeners; ls; ls = ls->next) {
    if (ls->bound_db && femu_slice_eq(project, femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len))) count++;
  }
  return count;
}
