CC ?= cc
CFLAGS ?= -std=c11 -O3 -Wall -Wextra -Werror
CPPFLAGS ?= -Inative/runtime -Inative/base -Inative/codec -Inative/codec/generated \
            -Inative/store -Inative/json -Inative/json/generated \
            -Inative/crypto -Inative/crypto/generated \
            -Inative/io -Inative/wire -Inative/wire/generated \
            -Inative/re2 -Inative/re2/generated -Inative/cel -Inative/cel/generated \
            -Inative/services -Inative/services/generated \
            -Inative/functions -Inative/functions/generated
LDFLAGS ?= -lm

BASE_SRCS := native/base/femu_arena.c native/base/femu_utf8.c
CODEC_SRCS := native/codec/generated/FemuPbWire.c native/codec/femu_order_key.c
STORE_SRCS := native/store/femu_cow_btree.c
JSON_SRCS := native/json/generated/FemuJsonEscape.c native/json/femu_json.c
CRYPTO_SRCS := native/crypto/generated/FemuCrypto.c native/crypto/femu_crypto.c
IO_SRCS := native/io/femu_clock.c native/io/femu_event_loop.c native/io/femu_server.c
WIRE_SRCS := native/wire/generated/FemuWireSpec.c native/wire/femu_wire.c
RE2_SRCS := native/re2/generated/FemuRe2Spec.c native/re2/femu_re2.c
CEL_SRCS := native/cel/generated/FemuCelSpec.c native/cel/femu_cel.c
SERVICES_SRCS := native/services/generated/FemuTxAggSpec.c native/services/generated/FemuStorageAuthSpec.c native/services/femu_services.c native/services/femu_storage.c native/services/femu_auth.c native/services/femu_appcheck.c
FUNCTIONS_SRCS := native/functions/generated/FemuFunctionsSpec.c native/functions/femu_functions.c native/functions/femu_tzdb_bundle.c native/functions/femu_functions_runtime.c
LIB_SRCS := $(BASE_SRCS) $(CODEC_SRCS) $(STORE_SRCS) $(JSON_SRCS) $(CRYPTO_SRCS) $(IO_SRCS) $(WIRE_SRCS) $(RE2_SRCS) $(CEL_SRCS) $(SERVICES_SRCS) $(FUNCTIONS_SRCS)

.PHONY: all build test test-serial test-asan test-leaks fuzz-replay fuzz diff-test bench verify-fstar verify-pal verify-cbmc verify-smt verify-tla verify-pict verify-mutation verify-all verify-all-serial clean

# ASan+UBSan build of the full test suite (any report aborts the run).
SAN_CFLAGS ?= -std=c11 -O1 -g -fno-omit-frame-pointer -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all
# Sanitizer runtimes ship with the system clang on macOS; elsewhere use $(CC).
SAN_CC ?= $(shell if [ -x /usr/bin/clang ]; then echo /usr/bin/clang; else echo $(CC); fi)
FUZZ_SECONDS ?= 60

all: build

build: build/test_main build/femu_cli

# Objects live under the compiler's name, so tmtc's instrumented baseline (CC=tmt-cc) and its source-replay
# builds (CC=/usr/bin/clang, in an APFS clone of this tree) never reuse each other's objects; a replay then
# recompiles only the mutated file. Header dependencies come from -MMD.
OBJ_ROOT := build/obj/$(notdir $(firstword $(CC)))
TEST_OBJS := $(patsubst %.c,$(OBJ_ROOT)/test/%.o,$(LIB_SRCS) test/test_main.c)
CLI_OBJS := $(patsubst %.c,$(OBJ_ROOT)/cli/%.o,$(LIB_SRCS) tools/femu_cli.c)

$(OBJ_ROOT)/test/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -DFEMU_TEST_ALLOC_COUNTERS=1 $(CPPFLAGS) -MMD -MP -c $< -o $@

$(OBJ_ROOT)/cli/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -MMD -MP -c $< -o $@

-include $(TEST_OBJS:.o=.d) $(CLI_OBJS:.o=.d)

build/test_main: $(TEST_OBJS)
	@mkdir -p build
	$(CC) $(CFLAGS) $(TEST_OBJS) $(LDFLAGS) -o build/test_main

build/femu_cli: $(CLI_OBJS)
	@mkdir -p build
	$(CC) $(CFLAGS) $(CLI_OBJS) $(LDFLAGS) -o build/femu_cli

# Every test/suites/*.suite group in its own process at once (the suites mostly wait on sockets and the Node
# worker); test-serial runs them all in one process, in order.
test: build/test_main build/femu_cli
	sh scripts/run-suites.sh ./build/test_main

test-serial: build/test_main build/femu_cli
	./build/test_main

# The sanitizer build is incremental too, under its own object tree.
SAN_OBJ_ROOT := build/obj/asan-$(notdir $(firstword $(SAN_CC)))
SAN_OBJS := $(patsubst %.c,$(SAN_OBJ_ROOT)/%.o,$(LIB_SRCS) test/test_main.c)

$(SAN_OBJ_ROOT)/%.o: %.c
	@mkdir -p $(dir $@)
	$(SAN_CC) $(SAN_CFLAGS) -DFEMU_TEST_ALLOC_COUNTERS=1 $(CPPFLAGS) -MMD -MP -c $< -o $@

-include $(SAN_OBJS:.o=.d)

build/test_main_asan: $(SAN_OBJS)
	@mkdir -p build
	$(SAN_CC) $(SAN_CFLAGS) $(SAN_OBJS) $(LDFLAGS) -o build/test_main_asan

# The live Functions E2E suites spawn build/femu_cli and the Node worker, so the release CLI must exist too.
test-asan: build/test_main_asan build/femu_cli
	ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 sh scripts/run-suites.sh ./build/test_main_asan

# Runs the whole suite and fails if anything allocated is never freed (macOS: leaks --atExit; elsewhere LSan).
test-leaks: build/test_main build/test_main_asan build/femu_cli
	sh scripts/run-leaks.sh

# Replays the committed fuzz corpus (test/fuzz/corpus) under ASan+UBSan; needs only the system compiler.
fuzz-replay:
	sh scripts/run-fuzz.sh replay

# Coverage-guided libFuzzer exploration of every target for FUZZ_SECONDS each (needs an LLVM with libFuzzer).
fuzz:
	sh scripts/run-fuzz.sh fuzz $(FUZZ_SECONDS)

diff-test: build/femu_cli
	sh scripts/run-diff-test.sh

bench: build/femu_cli
	sh scripts/run-bench.sh

verify-fstar:
	sh scripts/verify-fstar.sh

verify-pal:
	sh scripts/verify-pal.sh

verify-cbmc:
	sh scripts/verify-cbmc.sh

verify-smt:
	sh scripts/verify-smt.sh

verify-tla:
	sh scripts/verify-tla.sh

verify-pict:
	sh scripts/verify-pict.sh

verify-mutation:
	sh scripts/verify-mutation.sh

# Every layer in parallel, with content-addressed caches (pass VERIFY_ARGS=--no-cache to re-verify everything).
verify-all:
	sh scripts/verify-all.sh $(VERIFY_ARGS)

# The same gates one after another (plain make dependencies; useful when debugging a single failing layer).
verify-all-serial: verify-pict verify-tla verify-smt verify-fstar verify-pal verify-cbmc test test-asan fuzz-replay diff-test

clean:
	rm -rf build tools/diff-oracle/target
