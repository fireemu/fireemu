CC ?= cc
CFLAGS ?= -std=c11 -O3 -Wall -Wextra -Werror
CPPFLAGS ?= -Inative/runtime -Inative/base -Inative/codec -Inative/codec/generated \
            -Inative/store -Inative/json -Inative/json/generated \
            -Inative/crypto -Inative/crypto/generated \
            -Inative/io -Inative/wire -Inative/wire/generated \
            -Inative/re2 -Inative/re2/generated -Inative/cel -Inative/cel/generated \
            -Inative/services -Inative/services/generated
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
SERVICES_SRCS := native/services/generated/FemuTxAggSpec.c native/services/generated/FemuStorageAuthSpec.c native/services/femu_services.c native/services/femu_storage.c native/services/femu_auth.c
LIB_SRCS := $(BASE_SRCS) $(CODEC_SRCS) $(STORE_SRCS) $(JSON_SRCS) $(CRYPTO_SRCS) $(IO_SRCS) $(WIRE_SRCS) $(RE2_SRCS) $(CEL_SRCS) $(SERVICES_SRCS)

.PHONY: all build test diff-test bench verify-fstar verify-pal verify-cbmc verify-smt verify-tla verify-pict verify-mutation verify-all clean

all: build

build: build/test_main build/femu_cli

build/test_main: $(LIB_SRCS) test/test_main.c
	@mkdir -p build
	$(CC) $(CFLAGS) -DFEMU_TEST_ALLOC_COUNTERS=1 $(CPPFLAGS) $(LIB_SRCS) test/test_main.c $(LDFLAGS) -o build/test_main

build/femu_cli: $(LIB_SRCS) tools/femu_cli.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(CPPFLAGS) $(LIB_SRCS) tools/femu_cli.c $(LDFLAGS) -o build/femu_cli

test: build/test_main build/femu_cli
	./build/test_main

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

verify-all: verify-pict verify-tla verify-smt verify-fstar verify-pal verify-cbmc test diff-test

clean:
	rm -rf build tools/diff-oracle/target
