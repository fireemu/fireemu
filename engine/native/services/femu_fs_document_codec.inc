/* --- FieldPath & DocumentMask Helpers --- */

/* A valid segment costs at least one byte plus its separator. Pipeline aliases can be deeper than stored documents. */
enum { FS_PIPELINE_PATH_PARTS = (FEMU_MAX_FIELD_PATH_BYTES + 1U) / 2U };

/* Longest string (UTF-8 bytes) or bytes value, and the largest document (reference `limits.rs`). */
#define FEMU_FS_MAX_VALUE_BYTES 1048487U
#define FEMU_FS_MAX_DOCUMENT_BYTES 1048576U
#define FEMU_FS_MAX_DOCUMENT_BYTES_ENTERPRISE (16U * 1024U * 1024U)
/* Longest field path, in the bytes of its segments joined by dots (reference `field_path.rs`). */
#define FEMU_FS_MAX_PATH_BYTES 1500U

/* Room for the decoded segments of a field path. A path that decodes to at most 1500 bytes (`femu_fs_fp_fits`) has
 * no quoted segment holding more than twice its decoded bytes, so each of its escaped segments fits in what is left. */
#define FS_PATH_SCRATCH 3072U

/* The segment at `*position` with its escapes decoded into `*out`, and `*position` moved to the next one; `*raw` (when
 * not NULL) is its content as written. A segment with escapes is decoded into `scratch`; false when its raw bytes do
 * not fit in `cap`, so a caller never takes the raw spelling for the decoded name. */
static bool fs_next_field_segment(femu_slice_t fp, size_t *position, uint8_t *scratch, size_t cap, femu_slice_t *out,
                                  femu_slice_t *raw) {
  size_t lo, hi, next;
  uint32_t mode = femu_svc_field_plan(fp.ptr, fp.len, *position, scratch != NULL, cap, &lo, &hi, &next);
  *position = next;
  size_t raw_len = 0U;
  uint32_t act = femu_tail_field_seg_action(mode, lo, hi, &raw_len);
  if (raw != NULL) *raw = femu_slice_from_bytes(fp.ptr + lo, raw_len);
  *out = femu_slice_from_bytes(fp.ptr + lo, raw_len);
  if (act != 2U) return act == 1U;
  *out = femu_slice_from_bytes(scratch, femu_fs_fp_unescape(fp.ptr, lo, hi, scratch));
  return true;
}

/* Splits `fp` into at most `capacity` segments, decoding the escaped ones into `scratch` (`cap` bytes, or NULL).
 * Zero when a segment cannot be decoded. */
static size_t fs_split_segments(femu_slice_t fp, femu_slice_t *segments, size_t capacity, uint8_t *scratch, size_t cap) {
  size_t count = 0U, i = 0U, used = 0U;
  while (femu_tail_split_loop_guard(i, fp.len, count, capacity) == 1U) {
    uint8_t *room = scratch != NULL ? scratch + used : NULL;
    size_t avail = femu_tail_split_scratch_room(used, cap, scratch != NULL);
    femu_slice_t segment;
    if (!fs_next_field_segment(fp, &i, room, avail, &segment, NULL)) return 0U;
    if (!femu_svc_advance_scratch(used, cap, room != NULL && segment.ptr == room, segment.len, &used)) return 0U;
    segments[count] = segment;
    ++count;
  }
  return count;
}

/* The decoded segments of `fp`; zero when it decodes to more than the 1500 bytes of the field path limit. Paths that
 * reach a split without the field path checks (findNearest's distanceResultField, a direct update) meet the limit here. */
static size_t split_field_path(femu_slice_t fp, femu_slice_t out_segs[32], uint8_t scratch[FS_PATH_SCRATCH]) {
  if (!femu_fs_fp_fits(fp.ptr, fp.len, FEMU_FS_MAX_PATH_BYTES)) return 0U;
  return fs_split_segments(fp, out_segs, 32U, scratch, FS_PATH_SCRATCH);
}

static const femu_value_t *lookup_field_path(const femu_value_t *fields_map, femu_slice_t fp) {
  if (!fp.len) return NULL;
  const femu_value_t *cur = fields_map;
  size_t position = 0;
  uint8_t scratch[FS_PATH_SCRATCH];
  while (position < fp.len) {
    femu_slice_t segment;
    if (!fs_next_field_segment(fp, &position, scratch, sizeof(scratch), &segment, NULL)) return NULL;
    if (femu_tail_lookup_node_action(cur != NULL, cur ? cur->kind : 0U, FEMU_VAL_MAP) == 0U) return NULL;
    const femu_value_t *found = NULL;
    for (size_t i = 0U; i < cur->u.map_val.count; i++) {
      femu_slice_t key = cur->u.map_val.entries[i].key;
      if (femu_svc_name_matches(key.ptr, key.len, segment.ptr, segment.len)) {
        found = cur->u.map_val.entries[i].value;
        break;
      }
    }
    if (found == NULL) return NULL;
    cur = found;
  }
  return cur;
}

bool femu_fs_ttl_expired(const femu_value_t *fields, femu_slice_t path, uint32_t offset, femu_i128_t now) {
  const femu_value_t *v = lookup_field_path(fields, path);
  if (femu_tail_ttl_field_ready(v != NULL, v ? v->kind : 0U, FEMU_VAL_TIMESTAMP) == 0U) return false;
  uint32_t mode = femu_svc_ttl_clock(v->u.timestamp_val.seconds,
      femu_i128_cmp(now, femu_i128_from_sec_nanos(FEMU_FS_MIN_TIMESTAMP_SECS, 0)),
      femu_i128_cmp(now, femu_i128_from_sec_nanos(FEMU_FS_MAX_TIMESTAMP_SECS, 999999999)));
  if (mode == 0U) return false;
  femu_timestamp_t clock;
  if (mode == 2U)
    clock = (femu_timestamp_t){.seconds = FEMU_FS_MAX_TIMESTAMP_SECS, .nanos = 999999999};
  else clock = femu_services_i128_to_ts(now);
  return femu_fs_ttl_before(v->u.timestamp_val.seconds, v->u.timestamp_val.nanos, offset, clock.seconds, clock.nanos);
}

/* Each committed database has a timeline. The default session owns every project outside named sessions. */
bool femu_fs_admin_ttl_sweep(femu_services_t *svc, femu_slice_t project, femu_i128_t now, size_t *deleted) {
  *deleted = 0;
  if (femu_tail_ttl_sweep_step(svc->fs_admin != NULL, svc->firestore_store != NULL, *deleted, FEMU_FS_MAX_SWEEP_DELETES) != 2U) return true;
  bool named = femu_session_is_named(svc, project);
  for (const femu_fs_timeline_t *db = svc->fs_timelines;
       db && femu_tail_ttl_sweep_step(true, true, *deleted, FEMU_FS_MAX_SWEEP_DELETES) == 2U;
       db = db->next) {
    if (!fs_timeline_in_scope(named, named && femu_slice_eq(project, db->project),
                              !named && femu_session_is_named(svc, db->project))) continue;
    if (!femu_fs_admin_sweep_database(svc, db->project, db->database, now, deleted)) return false;
  }
  return true;
}

static int cmp_map_entry_key(const void *a, const void *b) {
  const femu_map_entry_t *ea = (const femu_map_entry_t *)a;
  const femu_map_entry_t *eb = (const femu_map_entry_t *)b;
  return (int)femu_tail_cmp_key_sign(femu_svc_key_order(ea->key.ptr, ea->key.len, eb->key.ptr, eb->key.len));
}

static int cmp_map_entry_key_stable(const void *a, const void *b) {
  const femu_map_entry_t *ea = (const femu_map_entry_t *)a;
  const femu_map_entry_t *eb = (const femu_map_entry_t *)b;
  int ord = (int)femu_tail_cmp_key_sign(femu_svc_key_order(ea->key.ptr, ea->key.len, eb->key.ptr, eb->key.len));
  if (ord != 0) return ord;
  return ea->value == eb->value ? 0 : (ea->value < eb->value ? -1 : 1);
}

static bool map_set_child(femu_value_t *map, const femu_slice_t *segs, size_t seg_cnt,
                          const femu_value_t *new_val, femu_arena_t *arena, femu_value_t sub_map);

static bool map_set_path(femu_value_t *map,
                         const femu_slice_t *segs,
                         size_t seg_cnt,
                         const femu_value_t *new_val, /* NULL = delete leaf */
                         femu_arena_t *arena) {
  if (!femu_tail_map_set_guard(seg_cnt, map != NULL, map ? map->kind : 0U, FEMU_VAL_MAP)) return false;
  femu_slice_t head = segs[0];

  ssize_t found_idx = -1;
  for (size_t i = 0U; i < map->u.map_val.count; i++) {
    if (femu_slice_eq(map->u.map_val.entries[i].key, head)) {
      found_idx = (ssize_t)i;
      break;
    }
  }

  bool child_map = seg_cnt > 1U && found_idx >= 0 && map->u.map_val.entries[found_idx].value->kind == FEMU_VAL_MAP;
  uint32_t edit = femu_svc_path_edit(seg_cnt, found_idx >= 0, new_val == NULL, child_map);
  if (edit == 0U) return true;
  if (edit <= 3U) {
    size_t cnt = map->u.map_val.count;
    size_t slots = femu_svc_edit_slots(cnt, edit, SIZE_MAX / sizeof(femu_map_entry_t));
    if (slots == 0U) {
      arena->allocation_failed = true;
      return false;
    }
    if (edit == 1U) {
      if (fs_fail_allocation(12)) {
        arena->allocation_failed = true;
        return false;
      }
      femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, slots * sizeof(femu_map_entry_t));
      if (ents == NULL) return false;
      for (size_t i = 0U; i < cnt - 1U; i++) {
        size_t source = femu_svc_delete_source(i, (size_t)found_idx, cnt);
        ents[i] = map->u.map_val.entries[source];
      }
      map->u.map_val.entries = ents;
      map->u.map_val.count = cnt - 1U;
      return true;
    }

    femu_value_t *vcopy = (femu_value_t *)femu_arena_alloc(arena, sizeof(femu_value_t));
    if (vcopy == NULL) return false;
    *vcopy = *new_val;

    femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, slots * sizeof(femu_map_entry_t));
    if (ents == NULL) return false;
    if (cnt > 0U) memcpy(ents, map->u.map_val.entries, cnt * sizeof(femu_map_entry_t));
    if (edit == 2U) {
      ents[found_idx].value = vcopy;
    } else {
      ents[cnt].key = femu_svc_arena_dup(arena, head);
      if (ents[cnt].key.ptr == NULL) return false;
      ents[cnt].value = vcopy;
      qsort(ents, slots, sizeof(femu_map_entry_t), cmp_map_entry_key);
    }
    map->u.map_val.entries = ents;
    map->u.map_val.count = slots;
    return true;
  }

  /* Nested path `segs[0].segs[1..]` */
  femu_value_t sub_map;
  memset(&sub_map, 0, sizeof(sub_map));
  sub_map.kind = FEMU_VAL_MAP;
  if (edit == 4U) sub_map = *map->u.map_val.entries[found_idx].value;
  return map_set_child(map, segs, seg_cnt, new_val, arena, sub_map);
}

static bool map_set_child(femu_value_t *map, const femu_slice_t *segs, size_t seg_cnt,
                          const femu_value_t *new_val, femu_arena_t *arena, femu_value_t sub_map) {
  /* A successful edit replaces the entry array even when deleting its last element.
   * A missing descendant leaves it unchanged, so no ancestor needs a copy. */
  const femu_map_entry_t *original = sub_map.u.map_val.entries;
  bool sub_ok = map_set_path(&sub_map, segs + 1U, seg_cnt - 1U, new_val, arena);
  uint32_t out = femu_tail_map_child_outcome(sub_ok, sub_map.u.map_val.entries == original);
  if (out == 0U) return false;
  if (out == 1U) return true;
  return map_set_path(map, segs, 1U, &sub_map, arena);
}

static bool apply_projection_mask(const femu_value_t *src_map,
                                  const femu_fs_mask_t *mask,
                                  femu_arena_t *arena,
                                  femu_value_t *out_map) {
  if (femu_svc_whole_document(mask != NULL, mask ? mask->count : 0U)) {
    *out_map = *src_map;
    return true;
  }
  memset(out_map, 0, sizeof(*out_map));
  out_map->kind = FEMU_VAL_MAP;
  for (size_t i = 0U; i < mask->count; i++) {
    const femu_value_t *v = lookup_field_path(src_map, mask->field_paths[i]);
    femu_slice_t segs[32];
    uint8_t segs_scratch[FS_PATH_SCRATCH];
    size_t scnt = v != NULL ? split_field_path(mask->field_paths[i], segs, segs_scratch) : 0U;
    if (femu_tail_projection_write_action(v != NULL, scnt) == 2U && !map_set_path(out_map, segs, scnt, v, arena)) return false;
  }
  return true;
}

bool femu_fs_doc_to_json(const femu_fs_doc_t *doc,
                         const femu_fs_mask_t *mask,
                         femu_arena_t *arena,
                         femu_slice_t *out_json) {
  femu_value_t projected;
  if (!apply_projection_mask(&doc->fields_map, mask, arena, &projected)) return false;

  char ct_buf[FEMU_RFC3339_MAX_BYTES];
  char ut_buf[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(
          femu_i128_from_sec_nanos(doc->create_time.seconds, doc->create_time.nanos),
          true,
          ct_buf,
          NULL) != FEMU_CLOCK_OK ||
      femu_format_rfc3339(
          femu_i128_from_sec_nanos(doc->update_time.seconds, doc->update_time.nanos),
          true,
          ut_buf,
          NULL) != FEMU_CLOCK_OK) {
    return false;
  }

  svc_buf_t b;
  sbuf_init(&b, arena, 256U);
  if (!sbuf_puts(&b, "{\"name\":") || !sbuf_put_json_str(&b, doc->name)) {
    sbuf_free(&b);
    return false;
  }
  if (projected.u.map_val.count > 0U) {
    if (!sbuf_puts(&b, ",\"fields\":{")) { sbuf_free(&b); return false; }
    for (size_t i = 0U;; i++) {
      uint32_t separator = femu_svc_field_separator(i, projected.u.map_val.count);
      if (!separator) break;
      if (separator == 2U && !sbuf_put_byte(&b, ',')) { sbuf_free(&b); return false; }
      if (!sbuf_put_json_str(&b, projected.u.map_val.entries[i].key) ||
          !sbuf_put_byte(&b, ':') ||
          !write_value_json(&b, projected.u.map_val.entries[i].value)) {
        sbuf_free(&b);
        return false;
      }
    }
    if (!sbuf_put_byte(&b, '}')) { sbuf_free(&b); return false; }
  }
  if (!sbuf_puts(&b, ",\"createTime\":\"") || !sbuf_puts(&b, ct_buf) ||
      !sbuf_puts(&b, "\",\"updateTime\":\"") || !sbuf_puts(&b, ut_buf) ||
      !sbuf_puts(&b, "\"}")) {
    sbuf_free(&b);
    return false;
  }
  return sbuf_finish_arena(&b, out_json);
}

/* --- Protobuf `Value` & `Document` Encoder / Decoder --- */

static bool sbuf_put_varint(svc_buf_t *b, uint64_t v) {
  uint8_t tmp[10] = {0};
  size_t n = put_varint(tmp, v);
  size_t expect = femu_tail_varint_wire_len(v);
  return n == expect && sbuf_put(b, tmp, n);
}

static bool sbuf_put_tag_len(svc_buf_t *b, uint32_t field_no, size_t len) {
  uint64_t tag = femu_svc_wire_tag(field_no, 2U);
  size_t hdr_bytes = femu_tail_tag_len_header_bytes(tag, (uint64_t)len);
  return hdr_bytes >= 2U && sbuf_put_varint(b, tag) &&
         sbuf_put_varint(b, (uint64_t)len);
}

static bool encode_pb_value_mode(svc_buf_t *b, const femu_value_t *fv, uint32_t depth, bool canonical);

/* A frame holds offsets only. Growing the output cannot invalidate a parent.
 * Protobuf visits siblings backwards so each length is known when its tag is written.
 * Reverse each leaf and header once, then reverse the completed value once. */
typedef struct fs_output_frame {
  struct fs_output_frame *parent, *child;
  const femu_value_t *value;
  size_t next, start, child_start;
} fs_output_frame_t;

static bool fs_reverse_header(svc_buf_t *b, uint32_t tag, size_t size) {
  size_t offset = b->len;
  if (!sbuf_put_tag_len(b, tag, size)) return false;
  fs_reverse_tail(b->buf, offset, b->len);
  return true;
}

static bool fs_output_tree(svc_buf_t *b, const femu_value_t *v, bool wire) {
  size_t start = b->len;
  fs_output_frame_t root = {0}, *frame = &root;
  for (;;) {
    uint32_t nkind = femu_tail_tree_node_dispatch(v->kind, wire);
    bool map = nkind >= 4U;
    if (nkind <= 1U) {
      size_t offset = b->len;
      if (nkind == 1U) {
        if (!encode_pb_value_mode(b, v, 0, true)) return false;
        fs_reverse_tail(b->buf, offset, b->len);
      } else if (!write_value_json(b, v)) return false;
    } else {
      size_t count = map ? v->u.map_val.count : v->u.array_val.count;
      frame->value = v;
      frame->start = b->len;
      frame->next = 0;
      if (!wire) {
        if (!sbuf_puts(b, map ? "{\"mapValue\":{" : "{\"arrayValue\":{")) return false;
        if (count && !sbuf_puts(b, map ? "\"fields\":{" : "\"values\":[")) return false;
      }
      goto advance;
    }
    for (;;) {
      if (frame == &root) {
        if (wire) fs_reverse_tail(b->buf, start, b->len);
        return true;
      }
      frame = frame->parent;
      v = frame->value;
      map = v->kind == FEMU_VAL_MAP;
      if (wire) {
        size_t offset = frame->child_start;
        if (!fs_reverse_header(b, femu_svc_container_tag(map, true), femu_tail_tree_span_len(offset, b->len))) return false;
        if (map) {
          size_t kidx = femu_tail_tree_map_key_index(v->u.map_val.count, frame->next);
          femu_slice_t key = v->u.map_val.entries[kidx].key;
          size_t key_start = b->len;
          if (!sbuf_put(b, key.ptr, key.len)) return false;
          fs_reverse_tail(b->buf, key_start, b->len);
          if (!fs_reverse_header(b, 1U, key.len) || !fs_reverse_header(b, 1U, femu_tail_tree_span_len(offset, b->len))) return false;
        }
      }
advance:
      {
        size_t count = map ? v->u.map_val.count : v->u.array_val.count;
        size_t i = femu_svc_child_index(count, frame->next, wire);
        if (i < count) {
          uint32_t pref = femu_tail_tree_child_prefix(wire, map, i);
          if ((pref == 2U || pref == 4U) && !sbuf_put_byte(b, ',')) return false;
          if ((pref == 3U || pref == 4U) && (!sbuf_put_json_str(b, v->u.map_val.entries[i].key) || !sbuf_put_byte(b, ':'))) return false;
          v = map ? v->u.map_val.entries[i].value : &v->u.array_val.items[i];
          ++frame->next;
          frame->child_start = b->len;
          if (!frame->child) {
            frame->child = fs_fail_allocation(wire ? 1 : 2) ? NULL : femu_arena_calloc(b->arena, 1, sizeof(*frame));
            if (!frame->child) return false;
            frame->child->parent = frame;
          }
          frame = frame->child;
          break;
        }
        uint32_t close_act = femu_tail_tree_close_action(wire, map, count);
        if (close_act == 0U) {
          if (!fs_reverse_header(b, femu_svc_container_tag(map, false), femu_tail_tree_span_len(frame->start, b->len))) return false;
        } else {
          if (close_act >= 2U && !sbuf_put_byte(b, close_act == 3U ? '}' : ']')) return false;
          if (!sbuf_puts(b, "}}")) return false;
        }
      }
    }
  }
}

static bool encode_pb_map_entry_mode(svc_buf_t *b, femu_slice_t key, const femu_value_t *val, uint32_t field_no, uint32_t depth, bool canonical) {
  svc_buf_t vb;
  sbuf_init(&vb, b->arena, 64U);
  if (!(canonical ? fs_output_tree(&vb, val, true) : encode_pb_value_mode(&vb, val, depth, false))) {
    sbuf_free(&vb);
    return false;
  }
  uint8_t kl[10] = {0}, vl[10] = {0};
  size_t kl_n = put_varint(kl, (uint64_t)key.len);
  size_t vl_n = put_varint(vl, (uint64_t)vb.len);
  uint64_t entry_size = femu_svc_entry_size(key.len, vb.len, kl_n, vl_n, SIZE_MAX);
  if (!entry_size) { sbuf_free(&vb); return false; }
  size_t entry_len = (size_t)entry_size;
  bool ok = sbuf_put_tag_len(b, field_no, entry_len) &&
            sbuf_put_byte(b, 0x0AU) && sbuf_put(b, kl, kl_n) && sbuf_put(b, key.ptr, key.len) &&
            sbuf_put_byte(b, 0x12U) && sbuf_put(b, vl, vl_n) && sbuf_put(b, vb.buf, vb.len);
  sbuf_free(&vb);
  return ok;
}

static bool encode_pb_timestamp_msg(svc_buf_t *b, uint32_t field_no, femu_timestamp_t ts) {
  uint8_t seconds[10] = {0}, nanos[10] = {0}, sub[22] = {0};
  uint32_t mask = femu_svc_timestamp_mask(ts.seconds, ts.nanos);
  size_t raw_sec = (mask & 1U) ? put_varint(seconds, (uint64_t)ts.seconds) : 0U;
  size_t raw_ns = (mask & 2U) ? put_varint(nanos, ts.nanos) : 0U;
  size_t sec = 0U, ns = 0U;
  (void)femu_tail_pb_ts_active_lens(mask, raw_sec, raw_ns, &sec, &ns);
  size_t sp = femu_svc_time_payload(sub, seconds, sec, nanos, ns);
  return sbuf_put_tag_len(b, field_no, sp) && sbuf_put(b, sub, sp);
}

static bool encode_pb_geopoint_mode(svc_buf_t *b, double latitude, double longitude, bool canonical) {
  _Static_assert(sizeof(double) == 8U, "Protobuf double width changed");
  uint8_t gp[18] = {0};
  uint32_t mask = femu_svc_geopoint_mask(canonical, latitude == 0.0, longitude == 0.0);
  size_t p = femu_svc_point_payload(gp, mask, (const uint8_t *)&latitude, (const uint8_t *)&longitude);
  return sbuf_put_tag_len(b, 8U, p) && sbuf_put(b, gp, p);
}

/* Re-encode the merged wire tree before Firestore applies its domain restrictions.
 * The reader bounds recursion, including map entries and unknown groups. */
static bool encode_raw_pb_value(svc_buf_t *b, const pb_raw_value_t *v) {
  uint32_t field = v ? v->active_fno : 0U;
  uint32_t mode = femu_svc_raw_value_mode(field);
  switch (mode) {
    case FEMU_SVC_RAW_EMPTY:
      return true;
    case FEMU_SVC_RAW_BOOL:
      return sbuf_put_byte(b, 8U) && sbuf_put_byte(b, v->u.u64_val != 0U);
    case FEMU_SVC_RAW_INT:
      return sbuf_put_byte(b, 16U) && sbuf_put_varint(b, v->u.u64_val);
    case FEMU_SVC_RAW_NULL:
      return sbuf_put_byte(b, 88U) && sbuf_put_varint(b, (uint64_t)femu_fs_pb_int32(v->u.u64_val));
    case FEMU_SVC_RAW_DOUBLE:
      return sbuf_put_byte(b, 25U) && sbuf_put(b, &v->u.u64_val, 8U);
    case FEMU_SVC_RAW_SLICE:
      return sbuf_put_tag_len(b, field, v->u.slice_val.len) &&
             sbuf_put(b, v->u.slice_val.ptr, v->u.slice_val.len);
    case FEMU_SVC_RAW_POINT:
      return encode_pb_geopoint_mode(b, v->u.gp.lat, v->u.gp.lng, true);
    case FEMU_SVC_RAW_TIME:
      return encode_pb_timestamp_msg(b, field, (femu_timestamp_t){v->u.ts.seconds, (uint32_t)v->u.ts.nanos});
    case FEMU_SVC_RAW_MAP: case FEMU_SVC_RAW_ARRAY: case FEMU_SVC_RAW_MESSAGE:
      break;
    default:
      return false;
  }

  svc_buf_t body;
  sbuf_init(&body, b->arena, 0U);
  bool ok = true;
  uint32_t ckind = femu_tail_pb_raw_container_kind(mode, FEMU_SVC_RAW_MESSAGE, FEMU_SVC_RAW_ARRAY, FEMU_SVC_RAW_MAP);
  if (ckind == 1U) {
    /* Concatenation implements protobuf merge for validated submessages. */
    for (const pb_message_part_t *part = v->u.message.head; ok && part; part = part->next) {
      ok = sbuf_put(&body, part->payload.ptr, part->payload.len);
    }
  } else if (ckind == 2U) {
    for (const pb_raw_array_node_t *n = v->u.arr.head; ok && n; n = n->next) {
      svc_buf_t item;
      sbuf_init(&item, b->arena, 0U);
      ok = encode_raw_pb_value(&item, n->elem) &&
           sbuf_put_tag_len(&body, 1U, item.len) && sbuf_put(&body, item.buf, item.len);
      sbuf_free(&item);
    }
  } else {
    for (const pb_raw_map_node_t *n = v->u.map.head; ok && n; n = n->next) {
      svc_buf_t entry, item;
      sbuf_init(&entry, b->arena, 0U);
      sbuf_init(&item, b->arena, 0U);
      ok = encode_raw_pb_value(&item, n->val) &&
           sbuf_put_tag_len(&entry, 1U, n->key.len) && sbuf_put(&entry, n->key.ptr, n->key.len) &&
           sbuf_put_tag_len(&entry, 2U, item.len) && sbuf_put(&entry, item.buf, item.len) &&
           sbuf_put_tag_len(&body, 1U, entry.len) && sbuf_put(&body, entry.buf, entry.len);
      sbuf_free(&item);
      sbuf_free(&entry);
    }
  }
  ok = ok && sbuf_put_tag_len(b, field, body.len) && sbuf_put(b, body.buf, body.len);
  sbuf_free(&body);
  return ok;
}

bool femu_fs_roundtrip_pb_value(femu_slice_t wire, femu_arena_t *arena, femu_slice_t *out) {
  pb_raw_value_t root;
  bool dec_ok = femu_pb_decode_raw_value(wire, arena, true, &root) == FEMU_CODEC_OK;
  svc_buf_t b;
  if (dec_ok) sbuf_init(&b, arena, 0U);
  bool enc_ok = dec_ok && encode_raw_pb_value(&b, &root);
  uint32_t step = femu_tail_pb_roundtrip_step(dec_ok, enc_ok);
  if (step == 0U) return false;
  if (step == 1U) {
    sbuf_free(&b);
    return false;
  }
  return sbuf_finish_arena(&b, out);
}

static bool encode_pb_value_mode(svc_buf_t *b, const femu_value_t *fv, uint32_t depth, bool canonical) {
  /* Pipeline containers use fs_output_tree. Only the fixed vector sentinel nests here. */
  _Static_assert(FEMU_VAL_TIMESTAMP == 4 && FEMU_VAL_BYTES == 6 && FEMU_VAL_REFERENCE == 7 &&
                 FEMU_VAL_GEOPOINT == 8 && FEMU_VAL_VECTOR == 10, "Protobuf value discriminants changed");
  uint32_t field = femu_svc_value_field(fv->kind, depth);
  if (!field) return false;
  switch (femu_tail_pb_value_encode_kind(fv->kind)) {
    case 1U: /* FEMU_VAL_NULL */
      /* `11: null_value = 0` (`0x58, 0x00`) */
      return sbuf_put_byte(b, (uint8_t)femu_svc_wire_tag(field, 0U)) && sbuf_put_byte(b, 0x00U);
    case 2U: /* FEMU_VAL_BOOL */
      return sbuf_put_byte(b, (uint8_t)femu_svc_wire_tag(field, 0U)) && sbuf_put_byte(b, fv->u.bool_val ? 1U : 0U);
    case 3U: /* FEMU_VAL_INT64 */
      return sbuf_put_byte(b, (uint8_t)femu_svc_wire_tag(field, 0U)) && sbuf_put_varint(b, (uint64_t)fv->u.int64_val);
    case 4U: /* FEMU_VAL_DOUBLE */
      return sbuf_put_byte(b, (uint8_t)femu_svc_wire_tag(field, 1U)) && sbuf_put(b, &fv->u.double_val, 8U);
    case 5U: /* FEMU_VAL_TIMESTAMP */
      return encode_pb_timestamp_msg(b, field, fv->u.timestamp_val);
    case 6U: /* FEMU_VAL_STRING / BYTES / REFERENCE */
      return sbuf_put_tag_len(b, field, fv->u.slice_val.len) &&
             sbuf_put(b, fv->u.slice_val.ptr, fv->u.slice_val.len);
    case 7U: /* FEMU_VAL_GEOPOINT */
      return encode_pb_geopoint_mode(b, fv->u.geopoint_val.latitude, fv->u.geopoint_val.longitude, canonical);
    case 8U: { /* FEMU_VAL_ARRAY */
      svc_buf_t ab;
      sbuf_init(&ab, b->arena, 64U);
      for (size_t i = 0U; i < fv->u.array_val.count; i++) {
        svc_buf_t eb;
        sbuf_init(&eb, b->arena, 32U);
        if (!encode_pb_value_mode(&eb, &fv->u.array_val.items[i], depth + 1U, canonical) ||
            !sbuf_put_tag_len(&ab, 1U, eb.len) || !sbuf_put(&ab, eb.buf, eb.len)) {
          sbuf_free(&eb);
          sbuf_free(&ab);
          return false;
        }
        sbuf_free(&eb);
      }
      bool ok = sbuf_put_tag_len(b, field, ab.len) && sbuf_put(b, ab.buf, ab.len);
      sbuf_free(&ab);
      return ok;
    }
    case 9U: { /* FEMU_VAL_VECTOR */
      /* Encode Vector sentinel as MapValue `{ "__type__": "__vector__", "value": [dims...] }` */
      size_t vbytes = femu_tail_pb_vector_items_bytes(fv->u.vector_val.count, sizeof(femu_value_t), SIZE_MAX);
      if (fv->u.vector_val.count > 0U && vbytes == 0U) return false;
      femu_value_t *items = vbytes ? (femu_value_t *)femu_arena_alloc(b->arena, vbytes) : NULL;
      if (fv->u.vector_val.count > 0U && items == NULL) return false;
      for (size_t i = 0U; i < fv->u.vector_val.count; i++) {
        memset(&items[i], 0, sizeof(items[i]));
        items[i].kind = FEMU_VAL_DOUBLE;
        items[i].u.double_val = fv->u.vector_val.dims[i];
      }
      femu_value_t tv = {.kind = FEMU_VAL_STRING, .u.slice_val = femu_slice_from_cstr("__vector__")};
      femu_value_t av = {.kind = FEMU_VAL_ARRAY, .u.array_val = {items, fv->u.vector_val.count}};
      femu_map_entry_t ents[2] = {
          {femu_slice_from_cstr("__type__"), &tv},
          {femu_slice_from_cstr("value"), &av}};
      femu_value_t mv = {.kind = FEMU_VAL_MAP, .u.map_val = {ents, 2U}};
      return encode_pb_value_mode(b, &mv, depth, canonical);
    }
    case 10U: { /* FEMU_VAL_MAP */
      svc_buf_t mb;
      sbuf_init(&mb, b->arena, 64U);
      for (size_t i = 0U; i < fv->u.map_val.count; i++) {
        if (!encode_pb_map_entry_mode(
                &mb, fv->u.map_val.entries[i].key, fv->u.map_val.entries[i].value, 1U, depth + 1U, canonical)) {
          sbuf_free(&mb);
          return false;
        }
      }
      bool ok = sbuf_put_tag_len(b, field, mb.len) && sbuf_put(b, mb.buf, mb.len);
      sbuf_free(&mb);
      return ok;
    }
    default:
      return false;
  }
}

/* Copies stored `1: entry` fields as the `2: entry` fields of a Document. */
static bool sbuf_put_stored_entries(svc_buf_t *b, femu_slice_t entries) {
  size_t from = b->len;
  if (!sbuf_put(b, entries.ptr, entries.len)) return false;
  size_t body;
  for (size_t at = from; at < b->len;) {
    size_t last = femu_fs_raw_span(b->buf, at + 1U, b->len, &body);
    if (last == 0U) return false;
    b->buf[at] = 0x12U;
    at = last;
  }
  return true;
}

bool femu_fs_doc_to_pb(const femu_fs_doc_t *doc,
                       const femu_fs_mask_t *mask,
                       femu_arena_t *arena,
                       femu_slice_t *out_pb) {
  femu_value_t projected;
  if (!apply_projection_mask(&doc->fields_map, mask, arena, &projected)) return false;

  /* A query row whose stored entries are already in encoded form carries them whole, as bytes. */
  bool stored = projected.kind == FEMU_VAL_BYTES;
  femu_slice_t entries = stored ? projected.u.slice_val : (femu_slice_t){0};
  svc_buf_t b;
  sbuf_init(&b, arena, 256U);
  if (!sbuf_put_tag_len(&b, 1U, doc->name.len) || !sbuf_put(&b, doc->name.ptr, doc->name.len) ||
      (stored && !sbuf_put_stored_entries(&b, entries))) {
    sbuf_free(&b);
    return false;
  }
  for (size_t i = 0U; !stored; i++) {
    uint32_t tag = femu_svc_doc_tag(false, i, projected.u.map_val.count);
    if (!tag) break;
    if (!encode_pb_map_entry_mode(
            &b, projected.u.map_val.entries[i].key, projected.u.map_val.entries[i].value, tag, 0U, false)) {
      sbuf_free(&b);
      return false;
    }
  }
  uint32_t ts_bits = femu_tail_pb_doc_ts_emit(
      femu_svc_timestamp_mask(doc->create_time.seconds, doc->create_time.nanos),
      femu_svc_timestamp_mask(doc->update_time.seconds, doc->update_time.nanos));
  if ((ts_bits & 1U) != 0U && !encode_pb_timestamp_msg(&b, 3U, doc->create_time)) {
    sbuf_free(&b);
    return false;
  }
  if ((ts_bits & 2U) != 0U && !encode_pb_timestamp_msg(&b, 4U, doc->update_time)) {
    sbuf_free(&b);
    return false;
  }
  return sbuf_finish_arena(&b, out_pb);
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
static _Thread_local bool s_fs_query_reference;
#endif

typedef struct { femu_slice_t key, value; } fs_raw_hit_t;

/* Publish hits only after validating the entire row, including the suffix beyond the last wanted key. */
static bool fs_select_entries(femu_slice_t owned_pb, uint32_t entry_field_no, bool parse_doc_name,
                              const femu_slice_t *wanted, size_t wanted_count, fs_raw_hit_t hits[8], size_t *count) {
  if (!wanted || wanted_count > 8U || parse_doc_name || entry_field_no != 1U) return false;
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (s_fs_query_reference) return false;
#endif
  size_t entry_cnt = 0U;
  femu_slice_t previous = {0};
  for (size_t at = 0U; at < owned_pb.len;) {
    size_t k, end, v;
    size_t next = femu_fs_raw_entry(owned_pb.ptr, at, owned_pb.len, &k, &end, &v);
    if (!next) return false;
    femu_slice_t key = femu_slice_from_bytes(owned_pb.ptr + k, end - k);
    if (!femu_utf8_validate(key.ptr, key.len) ||
        (at && femu_tail_cmp_key_sign(femu_svc_key_order(previous.ptr, previous.len, key.ptr, key.len)) >= 0)) {
      return false;
    }
    previous = key;
    for (size_t i = 0U; i < wanted_count; i++) {
      if (!femu_slice_eq(wanted[i], key)) continue;
      size_t slot = femu_fs_raw_hit(entry_cnt, wanted_count);
      if (!slot) return false;
      hits[entry_cnt].key = key;
      hits[entry_cnt].value = femu_slice_from_bytes(owned_pb.ptr + v, next - v);
      entry_cnt = slot;
      break;
    }
    at = next;
  }
  *count = entry_cnt;
  return true;
}

static bool fs_decode_entry_value(femu_slice_t vslice, bool parse_doc_name, femu_arena_t *arena,
                                  femu_value_t *out, bool *out_oom) {
  femu_value_t decoded_v = {0};
  femu_codec_err_t cerr = FEMU_CODEC_OK;
  /* FPB2 emits a single canonical string tag. Keep the checked length and fall back on any other encoding. */
  uint32_t first = 0U, last = 0U;
  if (!parse_doc_name && vslice.len >= 3U && vslice.ptr[0] == 0x8aU && vslice.ptr[1] == 1U &&
      FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)vslice.ptr, (uint32_t)vslice.len, 2U,
                                  (uint32_t)vslice.len, &first, &last) == 0U && last == vslice.len) {
    decoded_v.kind = FEMU_VAL_STRING;
    decoded_v.u.slice_val = femu_slice_from_bytes(vslice.ptr + first, last - first);
  } else {
    cerr = fs_decode_pb_value(vslice, arena, &decoded_v);
  }
  uint32_t dstat = femu_tail_pb_entry_decode_status((uint32_t)cerr, (uint32_t)FEMU_CODEC_OK, (uint32_t)FEMU_CODEC_ERR_OOM);
  if (dstat != 0U) {
    if (dstat == 2U && out_oom != NULL) *out_oom = true;
    return false;
  }

  *out = decoded_v;
  return true;
}

/* Decode repeated `entry_field_no: MapEntry { 1: string key, 2: Value value }` directly at
 * top-level `depth = 0` so `Document.fields` does not consume a synthetic outer `MapValue` level! */
static bool decode_pb_doc_entries(femu_slice_t pb_buf,
                                  uint32_t entry_field_no,
                                  bool parse_doc_name,
                                  femu_arena_t *arena,
                                  femu_slice_t *out_name,
                                  femu_value_t *out_fields_map,
                                  bool *out_oom,
                                  const femu_slice_t *wanted,
                                  size_t wanted_count, bool borrow) {
  if (out_oom != NULL) *out_oom = false;
  if (out_name != NULL) *out_name = femu_slice_from_bytes(NULL, 0U);
  memset(out_fields_map, 0, sizeof(*out_fields_map));
  out_fields_map->kind = FEMU_VAL_MAP;
  uint32_t lim = 0U;
  if (!femu_tail_pb_doc_limit_u32(pb_buf.len, &lim)) return false;

  /* Borrow only when the caller consumes every slice within the immutable read snapshot. */
  if (wanted && !wanted_count) return true;
  femu_slice_t owned_pb = borrow ? pb_buf : femu_svc_arena_dup(arena, pb_buf);
  if (pb_buf.len > 0U && owned_pb.ptr == NULL) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }

  uint32_t pos = 0U;
  size_t entry_cnt = 0U;
  fs_raw_hit_t hits[8];
  bool fast = fs_select_entries(owned_pb, entry_field_no, parse_doc_name, wanted, wanted_count, hits, &entry_cnt);
  while (!fast && pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wtype = 0U;
    if (femu_pb_tag((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &fno, &wtype, &next) != 0U) {
      return false;
    }
    pos = next;
    uint32_t member = femu_svc_doc_member(fno, wtype, entry_field_no, parse_doc_name);
    if (member == 1U) {
      uint32_t pf = 0U, pl = 0U;
      size_t nm_len = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &pf, &pl) != 0U ||
          !femu_tail_pb_delim_span(pf, pl, lim, &nm_len)) {
        return false;
      }
      femu_slice_t nm = femu_slice_from_bytes(owned_pb.ptr + pf, nm_len);
      if (nm.len > 0U && !femu_utf8_validate(nm.ptr, nm.len)) return false;
      if (out_name != NULL) *out_name = nm;
      pos = pl;
    } else if (member == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      entry_cnt++;
      pos = pl;
    } else {
      uint32_t snext = 0U;
      if (femu_pb_skip((uint8_t *)(uintptr_t)owned_pb.ptr, lim, wtype, pos, lim, &snext) != 0U) {
        return false;
      }
      pos = snext;
    }
  }

  /* FPB2 map keys are unique. The insertion check below also bounds malformed stored rows. */
  if (wanted && wanted_count < entry_cnt) entry_cnt = wanted_count;
  uint32_t plan = femu_svc_collection_plan(entry_cnt, true, SIZE_MAX / sizeof(femu_value_t), SIZE_MAX / sizeof(femu_map_entry_t));
  if (plan == 0U) return true;
  if (plan == 2U) {
    if (out_oom) *out_oom = true;
    return false;
  }

  femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, entry_cnt * sizeof(femu_map_entry_t));
  femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, entry_cnt * sizeof(femu_value_t));
  if (ents == NULL || vs == NULL) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }

  size_t actual_cnt = 0U;
  bool strictly_sorted = true;
  pos = 0U;
  while (fast ? actual_cnt < entry_cnt : pos < lim) {
    femu_slice_t kslice = femu_slice_from_bytes((const uint8_t *)"", 0U);
    femu_slice_t vslice = kslice;
    if (fast) {
      kslice = hits[actual_cnt].key;
      vslice = hits[actual_cnt].value;
    } else {
      uint32_t fno = 0U, next = 0U;
      uint8_t wtype = 0U;
      (void)femu_pb_tag((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &fno, &wtype, &next);
      pos = next;
      if (femu_svc_doc_member(fno, wtype, entry_field_no, parse_doc_name) != 2U) {
        uint32_t snext = 0U;
        (void)femu_pb_skip((uint8_t *)(uintptr_t)owned_pb.ptr, lim, wtype, pos, lim, &snext);
        pos = snext;
        continue;
      }
      uint32_t pf = 0U, pl = 0U;
      (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &pf, &pl);
      pos = pl;
      bool has_val = false;
      uint32_t ep = pf;
      while (ep < pl) {
        uint32_t ef = 0U, en = 0U;
        uint8_t ew = 0U;
        if (femu_pb_tag((uint8_t *)(uintptr_t)owned_pb.ptr, lim, ep, pl, &ef, &ew, &en) != 0U) {
          return false;
        }
        ep = en;
        uint32_t member = femu_svc_map_member(ef, ew);
        if (member == 1U) {
          uint32_t kpf = 0U, kpl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, ep, pl, &kpf, &kpl) != 0U) {
            return false;
          }
          kslice = femu_slice_from_bytes(owned_pb.ptr + kpf, (size_t)(kpl - kpf));
          ep = kpl;
        } else if (member == 2U) {
          uint32_t vpf = 0U, vpl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, ep, pl, &vpf, &vpl) != 0U) {
            return false;
          }
          vslice = femu_slice_from_bytes(owned_pb.ptr + vpf, (size_t)(vpl - vpf));
          has_val = true;
          ep = vpl;
        } else {
          uint32_t esn = 0U;
          if (femu_pb_skip((uint8_t *)(uintptr_t)owned_pb.ptr, lim, ew, ep, pl, &esn) != 0U) {
            return false;
          }
          ep = esn;
        }
      }

      if (!has_val || (parse_doc_name && femu_firestore_validate_field_name(kslice, false) != FEMU_PATH_OK)) {
        return false;
      }
      if (wanted) {
        size_t i = 0U;
        while (i < wanted_count && !femu_slice_eq(wanted[i], kslice)) i++;
        if (i == wanted_count) continue;
      }
    }
    /* Preserve decode errors (including OOM) before rejecting an excess duplicate. */
    femu_value_t decoded;
    if (!fs_decode_entry_value(vslice, parse_doc_name, arena, &decoded, out_oom) || actual_cnt >= entry_cnt) return false;
    /* Collect entries in O(1); track key-only strict ascending order so pre-sorted stored docs skip qsort/dedup. */
    if (!fast && strictly_sorted && actual_cnt > 0U &&
        femu_tail_cmp_key_sign(femu_svc_key_order(ents[actual_cnt - 1U].key.ptr, ents[actual_cnt - 1U].key.len,
                                                  kslice.ptr, kslice.len)) >= 0) {
      strictly_sorted = false;
    }
    vs[actual_cnt] = decoded;
    ents[actual_cnt].key = kslice;
    ents[actual_cnt].value = &vs[actual_cnt];
    actual_cnt++;
  }

  if (actual_cnt > 1U && !strictly_sorted) {
    qsort(ents, actual_cnt, sizeof(femu_map_entry_t), cmp_map_entry_key_stable);
    size_t write = 0U;
    for (size_t i = 0U; i < actual_cnt; i++) {
      if (i + 1U < actual_cnt &&
          femu_svc_name_matches(ents[i].key.ptr, ents[i].key.len, ents[i + 1U].key.ptr, ents[i + 1U].key.len)) {
        continue;
      }
      ents[write++] = ents[i];
    }
    actual_cnt = write;
  }
  out_fields_map->u.map_val.entries = ents;
  out_fields_map->u.map_val.count = actual_cnt;
  return true;
}

bool femu_fs_pb_to_doc_fields(femu_slice_t doc_pb,
                              femu_arena_t *arena,
                              femu_slice_t *out_name,
                              femu_value_t *out_fields_map) {
  return decode_pb_doc_entries(doc_pb, 2U, true, arena, out_name, out_fields_map, NULL, NULL, 0U, false);
}
