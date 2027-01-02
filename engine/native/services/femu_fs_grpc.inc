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
      if (name.len && (memchr(name.ptr, 0, name.len) != NULL ||
                       (femu_firestore_validate_field_name(name, false) != FEMU_PATH_OK && !fs_field_path_is_valid(name))))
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

#include "femu_fs_grpc_listing.inc"
#include "femu_fs_grpc_dispatch.inc"
#include "femu_fs_grpc_write.inc"
#include "femu_fs_grpc_listen.inc"
#include "femu_fs_grpc_webchannel.inc"
