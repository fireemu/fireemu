/* A numeric transform returns the new value and an array transform returns null. The response preserves their order. */
static FEMU_TEST_NOINLINE void test_fs_rpc_messages(void) {
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &tree));
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1048576U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  for (unsigned invalid = 0U; invalid < 2U; invalid++) {
    uint8_t document[128], integer[16], array[32], increment[64], append[64], write[320], request[512];
    size_t doc = fsc_pb_str(document, 0U, 1U, invalid ? FSC_NAME "/rpc/rejected" : FSC_NAME "/rpc/accepted");
    size_t number = fsc_pb_varint(integer, 0U, 2U, 37U);
    size_t items = fsc_pb_bytes(array, 0U, 1U, integer, number);
    size_t inc = fsc_pb_str(increment, 0U, 1U, "score");
    inc = fsc_pb_bytes(increment, inc, 3U, integer, number);
    size_t add = fsc_pb_str(append, 0U, 1U, "tags");
    add = fsc_pb_bytes(append, add, 6U, array, items);
    if (invalid) add = fsc_pb_bytes(append, add, 7U, array, items);
    size_t op = fsc_pb_bytes(write, 0U, 1U, document, doc);
    op = fsc_pb_bytes(write, op, 7U, increment, inc);
    op = fsc_pb_bytes(write, op, 7U, append, add);
    size_t n = fsc_pb_str(request, 0U, 1U, "projects/p1/databases/(default)");
    n = fsc_pb_bytes(request, n, 2U, write, op);
    const char *reason;
    uint8_t *framed;
    size_t length;
    bool mutated;
    uint32_t status = fsc_grpc(&svc, &arena, now, "Commit", "Bearer owner", request, n, &reason, &framed, &length, &mutated);
    CHECK(tree.entry_count == 1U);
    if (invalid) {
      CHECK(status == FEMU_GRPC_INVALID_ARGUMENT && !mutated);
    } else {
      CHECK(status == FEMU_GRPC_OK && mutated);
      const uint8_t *reply, *result, *value;
      size_t reply_len, result_len, value_len;
      uint64_t v;
      CHECK(fsc_grpc_msg(framed, length, &reply, &reply_len));
      CHECK(fsc_pb_get(reply, reply_len, 1U, 0U, &result, &result_len, NULL));
      CHECK(fsc_pb_get(result, result_len, 1U, 0U, NULL, NULL, NULL));
      CHECK(fsc_pb_get(result, result_len, 2U, 0U, &value, &value_len, NULL));
      CHECK(fsc_pb_get(value, value_len, 2U, 0U, NULL, NULL, &v) && v == 37U);
      CHECK(fsc_pb_get(result, result_len, 2U, 1U, &value, &value_len, NULL));
      CHECK(fsc_pb_get(value, value_len, 11U, 0U, NULL, NULL, &v) && v == 0U);
      CHECK(!fsc_pb_get(result, result_len, 2U, 2U, NULL, NULL, NULL));
    }
    free(framed);
  }
  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&tree);
}
