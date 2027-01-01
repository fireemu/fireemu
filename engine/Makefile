unexport PYTHONOPTIMIZE
PYTHON ?= python3 -B

# Acquire before prerequisites, including the reference comparisons. Each verify-all
# layer invokes make separately, so concurrent sanitizer and differential jobs queue here.
PORT_GOALS := test test-% diff-% public-rest-% conformance conformance-% verify-all-serial bench
# conformance-report takes the lock itself, and only for live runs (not --from-logs or --check-manifest);
# test-cbmc-program, test-report-script and test-re2-tables open no ports.
ifneq ($(if $(filter 1,$(FEMU_PORT_LOCK_HELD)),,$(filter-out test-pgs conformance-report test-cbmc-program test-report-script test-re2-tables,$(filter $(PORT_GOALS),$(MAKECMDGOALS)))),)
# The long compilations run first, so a checkout that is still building does not hold up the others. Their lock is
# the checkout's own. A failure here is reported by the build inside the port lock.
PORT_PREBUILD = $(if $(filter test test-serial test-leaks,$@),build/test_main) $(if $(filter test-asan test-leaks,$@),build/test_main_asan) build/femu_cli
.NOTPARALLEL:
.PHONY: $(MAKECMDGOALS)
$(MAKECMDGOALS):
	@mkdir -p build
	-@FEMU_PORT_LOCK_FILE=build/.prebuild.lock sh scripts/with-port-lock.sh $(MAKE) --no-print-directory -j$(or $(JOBS),8) $(PORT_PREBUILD) >/dev/null
	@sh scripts/with-port-lock.sh $(MAKE) --no-print-directory -j1 $@
else
# The system clang where there is one (what tmtc's source replays and the sanitizer builds use, so one object
# tree serves them all); GCC builds clean too (make CC=gcc).
ifeq ($(origin CC),default)
CC := $(shell if [ -x /usr/bin/clang ]; then echo /usr/bin/clang; else echo cc; fi)
endif
# Parallel compile jobs for the binaries the test targets need (macOS make 3.81 cannot set -j from a makefile,
# so those targets build through a recursive $(MAKE) -j).
JOBS ?= $(shell sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)
# The table checker of this checkout: an installed pict-check may be another version with other arguments.
PICT_CHECK := node $(CURDIR)/scripts/pict-check.mjs
# No fused multiply-add: clang forms it on arm64 and not on x86-64, and the sums of products then differ in the last bit.
CFLAGS ?= -std=c11 -O3 -ffp-contract=off -Wall -Wextra -Werror
CPPFLAGS ?= -Inative/runtime -Inative/base -Inative/os -Inative/codec -Inative/codec/generated \
            -Inative/store -Inative/json -Inative/json/generated \
            -Inative/crypto -Inative/crypto/generated \
            -Inative/io -Inative/wire -Inative/wire/generated \
            -Inative/re2 -Inative/re2/generated -Inative/cel -Inative/cel/generated \
            -Inative/services -Inative/services/generated \
            -Inative/functions -Inative/functions/generated
LDFLAGS ?= -lm
LDFLAGS += -pthread
LDLIBS += -lz

BASE_SRCS := native/base/femu_arena.c native/base/femu_format.c native/base/femu_utf8.c native/base/femu_dec2flt.c
# Unicode tables shared by the Firestore pipeline and Remote Config.
BASE_SRCS += native/base/femu_unicode.c native/base/femu_unicode_props.c native/base/femu_ref.c native/os/femu_thread.c native/os/femu_spawn.c
CODEC_SRCS := native/codec/generated/FemuPbWire.c native/codec/femu_order_key.c
CODEC_SRCS += native/codec/femu_pb_diag.c
STORE_SRCS := native/store/femu_cow_btree.c
JSON_SRCS := native/json/generated/FemuJsonEscape.c native/json/femu_json.c native/json/femu_serde_json.c
JSON_SRCS += native/json/femu_json_esf.c
JSON_SRCS += native/json/femu_google_json.c
CRYPTO_SRCS := native/crypto/generated/FemuCrypto.c native/crypto/femu_crypto.c
# Imported password hashes (accounts:batchCreate with a hashAlgorithm).
CRYPTO_SRCS += native/crypto/femu_pwhash.c
IO_SRCS := native/io/femu_clock.c native/io/femu_event_loop.c native/io/femu_event_hub.c native/io/femu_server.c native/io/femu_hub.c
WIRE_SRCS := native/wire/generated/FemuWireSpec.c native/wire/femu_wire.c
RE2_SRCS := native/re2/generated/FemuRe2Spec.c native/re2/femu_re2.c
CEL_SRCS := native/cel/generated/FemuCelSpec.c native/cel/femu_cel.c
SERVICES_SRCS := native/services/generated/FemuTxAggSpec.c native/services/generated/FemuStorageAuthSpec.c native/services/femu_services.c native/services/femu_storage.c native/services/femu_auth.c native/services/femu_appcheck.c
SERVICES_SRCS += native/services/femu_appcheck_pool.c
SERVICES_SRCS += native/services/femu_fs_pipeline.c
SERVICES_SRCS += native/services/femu_fs_json_syntax.c
# The compatibility profile, the configuration file, and one file per later product unit (one per line so
# parallel units never edit the same line).
IO_SRCS += native/io/femu_config.c
# WebSocket (RFC 6455) frames and the product ports: long-lived HTTP/1 answers, upgraded connections.
WIRE_SRCS += native/wire/generated/FemuWsSpec.c
WIRE_SRCS += native/wire/femu_ws.c native/wire/femu_grpc_diag.c
IO_SRCS += native/io/femu_product_port.c
IO_SRCS += native/io/femu_product_registry.c
IO_SRCS += native/io/femu_control_sessions.c native/io/femu_fault_plan.c
IO_SRCS += native/io/femu_firebase_json.c
IO_SRCS += native/io/femu_world_clone.c native/io/femu_wake.c native/io/femu_shard.c
IO_SRCS += native/io/femu_diag_bundle.c
SERVICES_SRCS += native/services/femu_profile.c native/services/femu_logging_emulator.c
SERVICES_SRCS += native/services/femu_auth_public.c
SERVICES_SRCS += native/services/femu_auth_providers.c
SERVICES_SRCS += native/services/femu_auth_saml_config.c native/services/femu_auth_saml_verify.c native/services/femu_auth_saml_xml.c native/services/femu_auth_saml_conditions.c
SERVICES_SRCS += native/services/femu_auth_oidc.c
SERVICES_SRCS += native/services/femu_auth_config.c native/services/femu_remote_config.c native/services/femu_remote_config_http.c
SERVICES_SRCS += native/services/femu_auth_import.c
SERVICES_SRCS += native/services/femu_auth_tenant.c
SERVICES_SRCS += native/services/femu_auth_session.c
SERVICES_SRCS += native/services/femu_auth_project.c
SERVICES_SRCS += native/services/femu_session_scope.c
SERVICES_SRCS += native/services/femu_text_catalog.c
SERVICES_SRCS += native/services/femu_auth_default_idps.c
SERVICES_SRCS += native/services/femu_rules_report.c
SERVICES_SRCS += native/services/femu_diag_log.c
SERVICES_SRCS += native/services/femu_firestore_admin.c
SERVICES_SRCS += native/services/femu_fs_managed_export.c
SERVICES_SRCS += native/services/femu_fs_index.c
SERVICES_SRCS += native/services/femu_fs_admin_grpc.c
SERVICES_SRCS += native/services/femu_fs_webchannel.c
SERVICES_SRCS += native/services/femu_fs_webchannel_server.c
SERVICES_SRCS += native/services/femu_storage_versions.c
SERVICES_SRCS += native/services/femu_storage_xml.c
SERVICES_SRCS += native/services/femu_storage_form.c
SERVICES_SRCS += native/services/femu_storage_production.c
SERVICES_SRCS += native/services/femu_storage_config.c
SERVICES_SRCS += native/services/femu_storage_glob.c
SERVICES_SRCS += native/services/femu_storage_quota.c
SERVICES_SRCS += native/services/femu_bearer.c
SERVICES_SRCS += native/services/femu_auth_view.c
FUNCTIONS_SRCS := native/functions/generated/FemuFunctionsSpec.c native/functions/femu_functions.c native/functions/femu_tzdb_bundle.c native/functions/femu_functions_runtime.c native/functions/femu_functions_discovery.c native/functions/femu_functions_python.c native/functions/femu_functions_worker_logs.c native/functions/femu_functions_ui_history.c native/functions/femu_eventarc.c native/functions/femu_eventarc_channels.c native/functions/femu_eventarc_strict.c native/functions/femu_eventarc_port.c
LIB_SRCS := $(BASE_SRCS) $(CODEC_SRCS) $(STORE_SRCS) $(JSON_SRCS) $(CRYPTO_SRCS) $(IO_SRCS) $(WIRE_SRCS) $(RE2_SRCS) $(CEL_SRCS) $(SERVICES_SRCS) $(FUNCTIONS_SRCS)
# Pub/Sub (native/pubsub): one file per line.
CPPFLAGS += -Inative/pubsub
# glibc hides POSIX/BSD declarations (clock_gettime, O_CLOEXEC, strdup) under plain -std=c11; macOS shows them.
ifeq ($(shell uname -s),Linux)
CPPFLAGS += -D_DEFAULT_SOURCE
endif
PUBSUB_SRCS += native/pubsub/femu_ps_error.c
PUBSUB_SRCS += native/pubsub/femu_ps_name.c
PUBSUB_SRCS += native/pubsub/femu_ps_message.c
PUBSUB_SRCS += native/pubsub/femu_ps_filter.c
PUBSUB_SRCS += native/pubsub/femu_ps_label.c
PUBSUB_SRCS += native/pubsub/femu_ps_diff.c
PUBSUB_SRCS += native/pubsub/generated/femu_ps_label_table.c
PUBSUB_SRCS += native/pubsub/generated/femu_ps_debug_table.c
PUBSUB_SRCS += native/pubsub/femu_ps_pb_wire.c
PUBSUB_SRCS += native/pubsub/generated/femu_ps_pb_schema.c
PUBSUB_SRCS += native/pubsub/femu_ps_pb_resource.c
PUBSUB_SRCS += native/pubsub/femu_ps_pb_diff.c
PUBSUB_SRCS += native/pubsub/femu_ps_registry.c native/pubsub/femu_ps_schema.c
PUBSUB_SRCS += native/pubsub/femu_ps_pb_delivery.c
PUBSUB_SRCS += native/pubsub/femu_ps_registry_diff.c
PUBSUB_SRCS += native/pubsub/femu_ps_clock.c
PUBSUB_SRCS += native/pubsub/femu_ps_delivery.c
PUBSUB_SRCS += native/pubsub/femu_ps_publish.c
PUBSUB_SRCS += native/pubsub/femu_ps_delivery_diff.c
PUBSUB_SRCS += native/pubsub/femu_ps_dead_letter_diff.c
PUBSUB_SRCS += native/pubsub/femu_ps_dead_letter.c
PUBSUB_SRCS += native/pubsub/femu_ps_snapshot.c
PUBSUB_SRCS += native/pubsub/femu_ps_snapshot_diff.c
PUBSUB_SRCS += native/pubsub/femu_ps_rest_json.c
PUBSUB_SRCS += native/pubsub/femu_ps_service.c
PUBSUB_SRCS += native/pubsub/femu_ps_rest.c
PUBSUB_SRCS += native/pubsub/femu_ps_grpc.c
PUBSUB_SRCS += native/pubsub/femu_ps_stream.c
PUBSUB_SRCS += native/pubsub/femu_ps_push.c
PUBSUB_SRCS += native/pubsub/femu_ps_pusher.c
PUBSUB_SRCS += native/pubsub/femu_ps_port.c
LIB_SRCS += $(PUBSUB_SRCS)

# Realtime Database (native/rtdb), one file per line.
CPPFLAGS += -Inative/rtdb
RTDB_SRCS += native/rtdb/femu_rtdb_key.c
RTDB_SRCS += native/rtdb/femu_rtdb_path.c
RTDB_SRCS += native/rtdb/femu_rtdb_number.c
RTDB_SRCS += native/rtdb/femu_rtdb_push_id.c
RTDB_SRCS += native/rtdb/femu_rtdb_server_value.c
RTDB_SRCS += native/rtdb/femu_rtdb_tree.c
RTDB_SRCS += native/rtdb/femu_rtdb_hash.c
RTDB_SRCS += native/rtdb/femu_rtdb_query.c
RTDB_SRCS += native/rtdb/femu_rtdb_rules_file.c
RTDB_SRCS += native/rtdb/femu_rtdb_rules_parse.c
RTDB_SRCS += native/rtdb/femu_rtdb_rules_check.c
RTDB_SRCS += native/rtdb/femu_rtdb_rules_regex.c
RTDB_SRCS += native/rtdb/femu_rtdb_rules_eval.c
RTDB_SRCS += native/rtdb/femu_rtdb_rules_store.c
RTDB_SRCS += native/rtdb/femu_rtdb_json.c
RTDB_SRCS += native/rtdb/femu_rtdb_body.c
RTDB_SRCS += native/rtdb/femu_rtdb_update.c
RTDB_SRCS += native/rtdb/femu_rtdb_namespace.c
RTDB_SRCS += native/rtdb/femu_rtdb_request.c
RTDB_SRCS += native/rtdb/femu_rtdb_rest.c
RTDB_SRCS += native/rtdb/femu_rtdb_server.c
LIB_SRCS += $(RTDB_SRCS)
# The Emulator UI listener (native/ui) and its embedded app (regenerated by scripts/ui-bundle.sh).
UI_SRCS := native/ui/femu_ui.c native/ui/femu_ui_assets.c native/ui/generated/femu_ui_bundle.c
LIB_SRCS += $(UI_SRCS)
CPPFLAGS += -Inative/ui -Inative/hosting
LIB_SRCS += native/hosting/femu_hosting.c native/hosting/femu_hosting_config.c

.PHONY: all build fuzz-replay-bins test test-serial test-asan test-tsan test-leaks fuzz-replay fuzz diff-test diff-test-firestore-pipeline diff-test-public-rest bench verify-fstar verify-pal verify-cbmc verify-smt verify-tla verify-pict verify-mutation verify-all verify-all-serial clean

# ASan+UBSan build of the full test suite (any report aborts the run).
SAN_CFLAGS ?= -std=c11 -O1 -g -ffp-contract=off -fno-omit-frame-pointer -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all
TSAN_CFLAGS ?= -std=c11 -O1 -g -ffp-contract=off -fno-omit-frame-pointer -Wall -Wextra -Werror -fsanitize=thread
# Sanitizer runtimes ship with the system clang on macOS; elsewhere use $(CC).
SAN_CC ?= $(shell if [ -x /usr/bin/clang ]; then echo /usr/bin/clang; else echo $(CC); fi)
# clang's UBSan checks 128-bit multiplications through __muloti4, which is in compiler-rt but not in the libgcc
# that clang links by default on Linux.
ifeq ($(shell uname -s),Linux)
ifneq ($(findstring clang,$(notdir $(firstword $(SAN_CC)))),)
SAN_LDLIBS += --rtlib=compiler-rt --unwindlib=libgcc
endif
endif
FUZZ_SECONDS ?= 60

all: build

build:
	@$(MAKE) --no-print-directory -j$(JOBS) build/test_main build/femu_cli

# Objects live under the compiler's name, so tmtc's instrumented baseline (CC=tmt-cc) and its source-replay
# builds (CC=/usr/bin/clang, in an APFS clone of this tree) never reuse each other's objects; a replay then
# recompiles only the mutated file. Header dependencies come from -MMD.
CLI_MODE := $(if $(filter 1,$(FEMU_RELEASE_CLI)),release,dev)
OBJ_ROOT := build/obj/$(notdir $(firstword $(CC)))$(if $(filter release,$(CLI_MODE)),-release)
TEST_OBJS := $(patsubst %.c,$(OBJ_ROOT)/test/%.o,$(LIB_SRCS) test/test_main.c test/test_tu_pubsub.c test/test_tu_rtdb.c test/test_tu_cov.c test/test_hosting.c test/test_functions_python.c test/test_eventarc.c)
CLI_SRCS := $(LIB_SRCS) tools/femu_cli.c tools/femu_cli_exec.c tools/femu_cli_hub_clients.c tools/femu_config_show.c tools/femu_cli_help.c tools/femu_cli_init.c tools/femu_cli_gcp_import.c tools/femu_cli_doctor.c
ifeq ($(FEMU_RELEASE_CLI),1)
CLI_SRCS := $(filter-out $(filter %_diff.c,$(PUBSUB_SRCS)),$(CLI_SRCS))
override CPPFLAGS += -DFEMU_RELEASE_CLI=1
endif
CLI_OBJS := $(patsubst %.c,$(OBJ_ROOT)/cli/%.o,$(CLI_SRCS))

# Files that run at start-up, on administrative and configuration requests or while reporting an error are compiled for
# size (-Oz with Clang, -Os with GCC), about 1 MiB less code. The Firestore query and commit paths, the B-tree, wire,
# crypto, JSON, codec, rules, Realtime Database and Pub/Sub delivery files stay at the level of CFLAGS. So does femu_eventarc_port.c, for
# which GCC 12 gives a format-truncation warning at -Os that it does not give at -O3. One file per line.
COLD_SRCS := tools/femu_cli.c
COLD_SRCS += native/json/femu_google_json.c
COLD_SRCS += native/rtdb/femu_rtdb_rules_parse.c
COLD_SRCS += native/rtdb/femu_rtdb_rules_check.c
COLD_SRCS += tools/femu_cli_exec.c
COLD_SRCS += tools/femu_cli_hub_clients.c
COLD_SRCS += tools/femu_config_show.c
COLD_SRCS += tools/femu_cli_help.c
COLD_SRCS += tools/femu_cli_init.c tools/femu_cli_gcp_import.c
COLD_SRCS += tools/femu_cli_doctor.c
COLD_SRCS += native/toml/femu_toml.c
COLD_SRCS += native/codec/femu_pb_diag.c
COLD_SRCS += native/wire/femu_grpc_diag.c
COLD_SRCS += native/io/femu_config.c
COLD_SRCS += native/io/femu_firebase_json.c
COLD_SRCS += native/io/femu_hub.c
COLD_SRCS += native/io/femu_control_sessions.c
COLD_SRCS += native/io/femu_fault_plan.c
COLD_SRCS += native/io/femu_product_registry.c
COLD_SRCS += native/io/femu_world_clone.c
COLD_SRCS += native/io/femu_diag_bundle.c native/services/femu_diag_log.c
COLD_SRCS += native/ui/femu_ui.c
COLD_SRCS += native/ui/femu_ui_assets.c
COLD_SRCS += native/hosting/femu_hosting.c
COLD_SRCS += native/hosting/femu_hosting_config.c
COLD_SRCS += native/services/femu_profile.c
COLD_SRCS += native/services/femu_logging_emulator.c
COLD_SRCS += native/services/femu_rules_report.c
COLD_SRCS += native/services/femu_appcheck.c
COLD_SRCS += native/services/femu_auth.c
COLD_SRCS += native/services/femu_auth_config.c
COLD_SRCS += native/services/femu_auth_default_idps.c
COLD_SRCS += native/services/femu_auth_import.c
COLD_SRCS += native/services/femu_auth_oidc.c
COLD_SRCS += native/services/femu_auth_project.c
COLD_SRCS += native/services/femu_auth_providers.c
COLD_SRCS += native/services/femu_auth_public.c
COLD_SRCS += native/services/femu_auth_saml_conditions.c
COLD_SRCS += native/services/femu_auth_saml_config.c
COLD_SRCS += native/services/femu_auth_saml_verify.c
COLD_SRCS += native/services/femu_auth_saml_xml.c
COLD_SRCS += native/services/femu_auth_session.c
COLD_SRCS += native/services/femu_auth_tenant.c
COLD_SRCS += native/services/femu_auth_view.c
COLD_SRCS += native/services/femu_session_scope.c
COLD_SRCS += native/services/femu_text_catalog.c
COLD_SRCS += native/services/femu_remote_config.c
COLD_SRCS += native/services/femu_remote_config_http.c
COLD_SRCS += native/services/femu_firestore_admin.c
COLD_SRCS += native/services/femu_fs_admin_grpc.c
COLD_SRCS += native/services/femu_fs_managed_export.c
COLD_SRCS += native/services/femu_storage_config.c
COLD_SRCS += native/services/femu_storage_form.c
COLD_SRCS += native/services/femu_storage_glob.c
COLD_SRCS += native/services/femu_storage_production.c
COLD_SRCS += native/services/femu_storage_versions.c
COLD_SRCS += native/services/femu_storage_xml.c
COLD_SRCS += native/functions/femu_functions.c
COLD_SRCS += native/functions/femu_functions_runtime.c
COLD_SRCS += native/functions/femu_functions_discovery.c
COLD_SRCS += native/functions/femu_functions_python.c
COLD_SRCS += native/functions/femu_functions_ui_history.c
COLD_SRCS += native/functions/femu_functions_worker_logs.c
COLD_SRCS += native/functions/femu_eventarc.c
COLD_SRCS += native/functions/femu_eventarc_channels.c
COLD_SRCS += native/functions/femu_eventarc_strict.c
COLD_SRCS += native/pubsub/femu_ps_error.c
COLD_SRCS += native/pubsub/femu_ps_diff.c
COLD_SRCS += native/pubsub/femu_ps_dead_letter_diff.c
COLD_SRCS += native/pubsub/femu_ps_delivery_diff.c
COLD_SRCS += native/pubsub/femu_ps_pb_diff.c
COLD_SRCS += native/pubsub/femu_ps_registry_diff.c
COLD_SRCS += native/pubsub/femu_ps_snapshot_diff.c

# What the compiler targets, asked of the compiler itself: a cross compiler does not target the host. These flags have
# their own variables because scripts/build-engine.sh gives CFLAGS and LDFLAGS on the command line.
CC_MACROS := $(shell $(CC) -dM -E -x c /dev/null 2>/dev/null)
SIZE_OPT := $(if $(filter -O0 -Og,$(CFLAGS)),,$(if $(findstring __clang__,$(CC_MACROS)),-Oz,-Os))
# The linker leaves out functions and tables that nothing refers to. Mach-O objects are always split by symbol, and the
# numbered fragments that -Oz moves out of line (thousands of OUTLINED_FUNCTION_n) stay out of the symbol table.
ifneq ($(findstring __APPLE__,$(CC_MACROS)),)
STRIP_DEPS := scripts/outlined-symbols.txt
STRIP_LDFLAGS := -Wl,-dead_strip -Wl,-non_global_symbols_strip_list,scripts/outlined-symbols.txt
else
STRIP_DEPS :=
SECTION_CFLAGS := -ffunction-sections -fdata-sections
STRIP_LDFLAGS := -Wl,--gc-sections
endif
$(patsubst %.c,$(OBJ_ROOT)/test/%.o,$(COLD_SRCS)) $(patsubst %.c,$(OBJ_ROOT)/cli/%.o,$(COLD_SRCS)): COLD_OPT := $(SIZE_OPT)

# Keep the haversine sum unfused on GCC as well as Clang.
$(OBJ_ROOT)/test/native/cel/femu_cel.o $(OBJ_ROOT)/cli/native/cel/femu_cel.o: CFLAGS += -ffp-contract=off

$(OBJ_ROOT)/test/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(COLD_OPT) $(SECTION_CFLAGS) -DFEMU_TEST_ALLOC_COUNTERS=1 $(CPPFLAGS) -MMD -MP -c $< -o $@

$(OBJ_ROOT)/cli/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(COLD_OPT) $(SECTION_CFLAGS) $(CPPFLAGS) -MMD -MP -c $< -o $@

-include $(wildcard $(TEST_OBJS:.o=.d) $(CLI_OBJS:.o=.d))

# For short local iterations, keep production objects identical and compile only the test driver at -O0.
ITER_DRIVER := $(OBJ_ROOT)/iterate/test_main.o
-include $(ITER_DRIVER:.o=.d)
$(ITER_DRIVER): test/test_main.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -O0 -DFEMU_TEST_ALLOC_COUNTERS=1 $(CPPFLAGS) -MMD -MP -c $< -o $@

build/test_main_iter: $(filter-out $(OBJ_ROOT)/test/test/test_main.o,$(TEST_OBJS)) $(ITER_DRIVER)
	$(CC) $(CFLAGS) $^ $(LDFLAGS) $(LDLIBS) -o $@

build/test_main: $(TEST_OBJS) $(STRIP_DEPS)
	@mkdir -p build
	$(CC) $(CFLAGS) $(TEST_OBJS) $(LDFLAGS) $(STRIP_LDFLAGS) $(LDLIBS) -o build/test_main

# Both modes publish to the same path. Relink when switching back to cached objects.
build/.cli-$(CLI_MODE):
	@mkdir -p build
	@rm -f build/.cli-dev build/.cli-release
	@touch $@

build/femu_cli: build/.cli-$(CLI_MODE) $(CLI_OBJS) $(STRIP_DEPS)
	@mkdir -p build
	$(CC) $(CFLAGS) $(CLI_OBJS) $(LDFLAGS) $(STRIP_LDFLAGS) $(LDLIBS) -o build/femu_cli

# External conformance drivers (test/conformance/<name>_driver.c) link the production library objects unchanged.
CONFORMANCE_LIB_OBJS := $(patsubst %.c,$(OBJ_ROOT)/cli/%.o,$(LIB_SRCS))
.PRECIOUS: $(OBJ_ROOT)/cli/test/conformance/%_driver.o
-include $(patsubst %.c,$(OBJ_ROOT)/cli/%.d,$(wildcard test/conformance/*_driver.c)) $(OBJ_ROOT)/cli/test/conformance/http_related.d
build/conformance/%_driver: $(OBJ_ROOT)/cli/test/conformance/%_driver.o $(CONFORMANCE_LIB_OBJS)
	@mkdir -p build/conformance
	$(CC) $(CFLAGS) $^ $(LDFLAGS) $(LDLIBS) -o $@

# External conformance: third-party test suites (test/external/) as the spec oracle and the Rust reference code
# paths (tools/conformance-oracle, versions pinned to the reference Cargo.lock) as the compatibility oracle.
.PHONY: conformance conformance-urls conformance-origin conformance-disposition conformance-jwt conformance-tz diff-order-fuzz diff-btree-fuzz conformance-oracle conformance-toml conformance-hpack conformance-crypto conformance-json conformance-ws conformance-re2 conformance-utf8 conformance-misc conformance-h2frames conformance-h2rules conformance-h2spec conformance-grpc conformance-grpc-java
CONFORMANCE_ORACLE_TARGET_DIR ?= build/conformance-oracle
WITH_ORACLE = python3 -B test/conformance/run_with_oracle.py "$(CONFORMANCE_ORACLE_TARGET_DIR)"
WITH_DIFF_DEBUG = python3 -B test/conformance/run_with_oracle.py --diff debug "$(QUERY_ORACLE_DIR)"
WITH_DIFF_RELEASE = python3 -B test/conformance/run_with_oracle.py --diff release "$(QUERY_ORACLE_DIR)"
WITH_HTTP_SIG = python3 -B test/conformance/run_with_oracle.py --http-sig build/http-sig
conformance-oracle:
	$(WITH_ORACLE)

conformance-toml: build/conformance/toml_driver build/femu_cli
	$(WITH_ORACLE) python3 -B test/conformance/compare_toml.py --mutants $(or $(TOML_MUTANTS),20000) --seed $(or $(TOML_MUTANT_SEED),1)

# hpack-test-case is fetched pinned by commit into build/external (network on first use).
# An HPACK decoder independent of the server and of h2 (golang.org/x/net/http2/hpack, pinned in go.sum).
build/conformance/conformance-oracle-go: tools/conformance-oracle-go/main.go tools/conformance-oracle-go/go.mod tools/conformance-oracle-go/go.sum
	@mkdir -p build/conformance
	cd tools/conformance-oracle-go && go build -mod=readonly -o ../../$@ .

conformance-hpack: build/conformance/hpack_driver build/conformance/conformance-oracle-go
	sh test/external/fetch.sh hpack-test-case
	$(WITH_ORACLE) python3 -B test/conformance/compare_hpack.py --mutants $(or $(HPACK_MUTANTS),20000) --seed $(or $(HPACK_MUTANT_SEED),1)

# HTTP/2 frame rules (RFC 9113 sections 3 to 6) on the Firestore h2c listener, compared with the RFC and with the
# Rust reference (FEMU_FIREEMU_REFERENCE, the fireemu executable). Differences are pinned in the script with reasons.
conformance-h2frames: build/femu_cli
	@test -x "$(FEMU_FIREEMU_REFERENCE)" || { echo "Set FEMU_FIREEMU_REFERENCE to the Rust fireemu executable" >&2; exit 1; }
	@if [ -n "$(FEMU_REFERENCE_REPO)" ]; then sh scripts/check-reference-fresh.sh "$(FEMU_REFERENCE_REPO)" "$(FEMU_FIREEMU_REFERENCE)"; fi
	python3 -B test/conformance/h2_frames.py build/femu_cli "$(FEMU_FIREEMU_REFERENCE)"

# A gRPC client independent of the server (grpc-go and the published Firestore stubs, pinned in go.sum) runs the
# same scenarios against femu_cli and the Rust reference (FEMU_FIREEMU_REFERENCE).
build/conformance/grpc-interop: tools/grpc-interop-go/main.go tools/grpc-interop-go/go.mod tools/grpc-interop-go/go.sum
	@mkdir -p build/conformance
	cd tools/grpc-interop-go && go build -mod=readonly -o ../../build/conformance/grpc-interop .

conformance-grpc: build/femu_cli build/conformance/grpc-interop
	@test -x "$(FEMU_FIREEMU_REFERENCE)" || { echo "Set FEMU_FIREEMU_REFERENCE to the Rust fireemu executable" >&2; exit 1; }
	@if [ -n "$(FEMU_REFERENCE_REPO)" ]; then sh scripts/check-reference-fresh.sh "$(FEMU_REFERENCE_REPO)" "$(FEMU_FIREEMU_REFERENCE)"; fi
	python3 -B test/conformance/grpc_interop.py build/femu_cli "$(FEMU_FIREEMU_REFERENCE)"

# The same scenarios with grpc-java (Netty) and the published Firestore Java stubs (tools/grpc-interop-java). Gradle
# resolves the versions in gradle.lockfile and checks each artifact's SHA-256 (gradle/verification-metadata.xml).
GRPC_INTEROP_JAVA := build/conformance/grpc-interop-java/install/grpc-interop-java/bin/grpc-interop-java
$(GRPC_INTEROP_JAVA): tools/grpc-interop-java/src/main/java/fireemu/interop/Main.java tools/grpc-interop-java/build.gradle tools/grpc-interop-java/gradle.lockfile tools/grpc-interop-java/gradle/verification-metadata.xml
	cd tools/grpc-interop-java && gradle --no-daemon -q installDist

conformance-grpc-java: build/femu_cli $(GRPC_INTEROP_JAVA)
	@test -x "$(FEMU_FIREEMU_REFERENCE)" || { echo "Set FEMU_FIREEMU_REFERENCE to the Rust fireemu executable" >&2; exit 1; }
	@if [ -n "$(FEMU_REFERENCE_REPO)" ]; then sh scripts/check-reference-fresh.sh "$(FEMU_REFERENCE_REPO)" "$(FEMU_FIREEMU_REFERENCE)"; fi
	python3 -B test/conformance/grpc_interop.py build/femu_cli "$(FEMU_FIREEMU_REFERENCE)" $(GRPC_INTEROP_JAVA)

# Every combination of frame type, target stream state and defect (verification/pict/h2-frame-rules.tsv) against
# what RFC 9113 allows; needs no reference.
conformance-h2rules: build/femu_cli
	python3 -B test/conformance/h2_frames.py build/femu_cli --pict verification/pict/h2-frame-rules.tsv

# h2spec v2.6.0 inside the disposable VM (needs zig, go and sbx; see the script). Not part of `conformance`, which
# needs none of them.
conformance-h2spec:
	sh scripts/conformance-h2spec.sh

# Crypto and encodings: NIST CAVP (SHA, HMAC, AES), Wycheproof (HMAC, PBKDF2, RSA PKCS#1 v1.5) and RFC vectors, plus
# random inputs against Python's hashlib, the OpenSSL command line and htpasswd, and checks of generated RSA keys.
conformance-crypto: build/conformance/crypto_driver
	for n in wycheproof nist-shs nist-hmac nist-aes; do sh test/external/fetch.sh $$n || exit 1; done
	python3 -B test/conformance/compare_crypto.py --random $(or $(CRYPTO_RANDOM),200) --seed $(or $(CRYPTO_SEED),1)

# JSON: JSONTestSuite (RFC 8259) and the reference's two readers (serde_json 1.0.157 and its core json.rs) on the
# suite and on generated documents, and serde_json's number formatting on 200,000 doubles.
conformance-json: build/conformance/json_driver
	sh test/external/fetch.sh JSONTestSuite
	$(WITH_ORACLE) python3 -B test/conformance/compare_json.py --generated $(or $(JSON_GENERATED),5000) --seed $(or $(JSON_SEED),1)

# WebSocket frames (RFC 6455, cases after Autobahn's sections 1-7 and 9) and seeded mutants against the reference's
# own decoder and assembler, plus the handshake key.
conformance-ws: build/conformance/ws_driver
	$(WITH_ORACLE) python3 -B test/conformance/compare_ws.py --mutants $(or $(WS_MUTANTS),20000) --seed $(or $(WS_SEED),1)

# Rules regex: RE2's search tests from the Go toolchain ($GOROOT/src/regexp/testdata, RE2_EXHAUSTIVE regexps from
# re2-exhaustive.txt.bz2 as well) and the reference's engine, plus 281 single-character class and case-folding
# patterns on every Unicode scalar value.
conformance-re2: build/conformance/re2_driver
	cd verification/pict && $(PICT_CHECK) re2_partial.pict re2_partial.seed.tsv re2_partial.tsv
	cd verification/pict && $(PICT_CHECK) re2_unicode.pict re2_unicode.seed.tsv re2_unicode.tsv
	$(WITH_ORACLE) python3 -B test/conformance/compare_re2.py --exhaustive $(or $(RE2_EXHAUSTIVE),3000)

# UTF-8 primitives against Python's strict decoder and Rust's std::str::from_utf8 (Utf8Error valid_up_to/error_len).
conformance-utf8: build/conformance/utf8_driver
	$(WITH_ORACLE) python3 -B test/conformance/compare_utf8.py --random $(or $(UTF8_RANDOM),100000)

# RFC 3339 timestamps, Cloud Storage matchGlob patterns and Storage XML error text against the reference's modules
# (tools/conformance-oracle `time` and `glob`) and the RFC 3339 / XML 1.0 rules.
conformance-misc: build/conformance/misc_driver
	$(WITH_ORACLE) python3 -B test/conformance/compare_misc.py --count $(or $(MISC_COUNT),20000)

# JWT (RFC 7515/7518 examples, Python hmac, the reference's decode_unsigned) through the crypto driver.
conformance-jwt: build/conformance/crypto_driver
	$(WITH_ORACLE) python3 -B test/conformance/compare_jwt.py --random $(or $(JWT_RANDOM),4000) --seed $(or $(JWT_SEED),1)
	$(WITH_ORACLE) python3 -B test/conformance/compare_jwt.py --pict verification/pict/jwt-tokens.tsv

# Time zones: every bundled IANA zone, UTC to local and local to UTC, against CPython's zoneinfo on the same TZif bytes.
conformance-tz: build/conformance/misc_driver
	python3 -B test/conformance/compare_tz.py --random $(or $(TZ_RANDOM),60) --seed $(or $(TZ_SEED),1)

# Storage Content-Disposition: RFC 5987 encoding of the file name and the reference's storage.rs values.
conformance-disposition: build/conformance/misc_driver
	$(WITH_ORACLE) python3 -B test/conformance/compare_disposition.py --count $(or $(DISPOSITION_COUNT),3000)

.PHONY: conformance-wpt-url
conformance-wpt-url:
	sh test/external/fetch.sh wpt-url

# Browser Origin policy: web-platform-tests' urltestdata.json and generated near-loopback origins, against the
# WHATWG URL parser (Node) and the reference's origin_is_local.
conformance-origin: build/conformance/misc_driver conformance-wpt-url
	$(WITH_ORACLE) python3 -B test/conformance/compare_origin.py --count $(or $(ORIGIN_COUNT),20000) --pict verification/pict/origin-values.tsv

conformance-urls: build/conformance/urls_driver conformance-wpt-url
	$(WITH_ORACLE) python3 -B test/conformance/compare_urls.py --count $(or $(URL_COUNT),30000) --seed $(or $(URL_SEED),793)

conformance: conformance-urls conformance-origin conformance-disposition conformance-toml conformance-hpack conformance-h2rules conformance-crypto conformance-jwt conformance-tz conformance-json conformance-ws conformance-re2 conformance-utf8 conformance-misc conformance-proto-grpc diff-proto-conformance diff-cel-fuzz diff-order-fuzz diff-btree-fuzz

# Every test/suites/*.suite group in its own process at once (the suites mostly wait on sockets and the Node
# worker); test-serial runs them all in one process, in order.
.PHONY: test-fn-remote-config
test-fn-remote-config:
	@mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) test/test_fn_remote_config.c $(JSON_SRCS) $(BASE_SRCS) native/io/femu_clock.c $(LDFLAGS) -o build/test_fn_remote_config
	./build/test_fn_remote_config

.PHONY: test-auth-attribute-numbers test-auth-updated-settings
test-auth-updated-settings:
	@mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) test/auth_updated_settings.c $(LDFLAGS) -o build/test_auth_updated_settings
	./build/test_auth_updated_settings

test-auth-attribute-numbers:
	@mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) test/test_cli_auth_attribute_numbers.c $(JSON_SRCS) $(BASE_SRCS) $(LDFLAGS) -o build/test_cli_auth_attribute_numbers
	./build/test_cli_auth_attribute_numbers

.PHONY: test-fs-grpc-wire
test-fs-grpc-wire:
	CC="$(CC)" python3 -B test/test_fs_grpc_wire.py
	CC="$(CC)" python3 -B test/test_fs_grpc_stream.py

.PHONY: test-cli-hub-clients
test-cli-hub-clients: build/femu_cli
	$(CC) $(CPPFLAGS) $(CFLAGS) test/test_cli_hub_clients.c -o build/test_cli_hub_clients
	./build/test_cli_hub_clients
	python3 test/test_cli_hub_clients.py

# Every random value comes from femu_crypto_random_bytes; no other file draws from the OS or from rand().
test-random-sources:
	sh scripts/check-random-sources.sh

# Compare the production database scans with the PAL scalar loops under both sanitizers.
.PHONY: check-fn-database-paths
check-fn-database-paths:
	@mkdir -p build/fn-database-paths
	$(SAN_CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror $(CPPFLAGS) -UNDEBUG -UC2PULSE -UFEMU_SCALAR_SCANS test/test_fn_database.c -o build/fn-database-paths/fast
	$(SAN_CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror $(CPPFLAGS) -UNDEBUG -UC2PULSE -DFEMU_SCALAR_SCANS test/test_fn_database.c -o build/fn-database-paths/scalar
	./build/fn-database-paths/fast build/fn-database-paths/fast.bin
	./build/fn-database-paths/scalar build/fn-database-paths/scalar.bin
	cmp build/fn-database-paths/fast.bin build/fn-database-paths/scalar.bin

test: check-fn-database-paths

.PHONY: check-fn-task-lookup
check-fn-task-lookup:
	@mkdir -p build
	$(SAN_CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror $(CPPFLAGS) -UNDEBUG test/test_functions_task_lookup_kernel.c -o build/test_functions_task_lookup_kernel
	./build/test_functions_task_lookup_kernel

test: check-fn-task-lookup

# The libc fast paths of native/pubsub/femu_ps_core_rules.h against the scalar loops PAL proves (ASan/UBSan).
.PHONY: test-ps-fast-paths
test-ps-fast-paths:
	@mkdir -p build/ps-fast-paths
	$(SAN_CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror $(CPPFLAGS) -c test/ps_fast_paths_tu.c -o build/ps-fast-paths/fast.o
	$(SAN_CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror $(CPPFLAGS) -DFEMU_SCALAR_SCANS -c test/ps_fast_paths_tu.c -o build/ps-fast-paths/scalar.o
	$(SAN_CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror test/test_ps_fast_paths.c build/ps-fast-paths/fast.o build/ps-fast-paths/scalar.o -o build/ps-fast-paths/test
	./build/ps-fast-paths/test

.PHONY: test-report-script
test-report-script:
	python3 -B test/conformance/test_report.py

.PHONY: test-idle-and-stream-gates
test-idle-and-stream-gates: build/femu_cli
	python3 -B scripts/gen-init-assets.py --check
	python3 -B test/test_idle_assets.py build/femu_cli
	python3 -B test/test_idle_tzdb.py
	python3 -B test/query_stream_window.py

test: test-idle-and-stream-gates

.PHONY: test-re2-tables
test-re2-tables:
	python3 -B test/conformance/test_re2_tables.py

# The Auth event tests skip without firebase-functions 0.7.0; the rest needs only the standard library.
.PHONY: test-python-runner
test-python-runner:
	python3 -B test/test_python_runner.py
	python3 -B test/test_event_concurrency.py

test: test-fs-grpc-wire test-report-script test-re2-tables test-python-runner check-proved-c check-cbmc-sources check-regression-guards test-random-sources test-ps-fast-paths test-win32-poll test-event-loop-poll test-spawn test-auth-attribute-numbers test-auth-updated-settings test-fn-remote-config
	sh test/port-lock.sh
	python3 -B test/run_suites_hang.py
	@if command -v node >/dev/null 2>&1; then node --test tools/runner-node/femu_isolation.test.mjs tools/runner-node/femu_runner.test.mjs tools/runner-node/femu_task_deadline.test.mjs tools/runner-node/femu_task_identity.test.mjs tools/conformance/storage-probe-audit.test.mjs; fi
	@$(MAKE) --no-print-directory -j$(JOBS) build/test_main build/femu_cli
	@if command -v node >/dev/null 2>&1; then node --test tools/runner-node/functions_http.test.mjs; fi
	python3 -B test/differential/denial_backpressure.py build/femu_cli
	python3 -B test/differential/remote_config.py --framing build/femu_cli
	@if command -v node >/dev/null; then python3 -B test/differential/remote_config.py --seed-functions build/femu_cli; fi
	python3 -B test/differential/firestore_webchannel_replace.py build/femu_cli
	python3 -B test/differential/snapshot_restore.py build/femu_cli
	python3 -B test/differential/engine_diagnostics.py
	python3 -B test/auth_withdraw_race.py
	@$(MAKE) --no-print-directory test-cli-hub-clients
	python3 -B test/test_cli_config_boundaries.py build/femu_cli
	python3 -B test/test_cli_profile.py build/femu_cli
	python3 -B test/test_auth_firestore_sdk.py build/femu_cli
	python3 -B test/test_cli_dx.py build/femu_cli
	python3 -B test/test_diag_bundle.py build/femu_cli
	python3 -B test/test_diag_redact_mutants.py
	python3 -B test/test_cli_import_limits.py build/femu_cli
	$(PYTHON) test/test_cli_init_from_project.py build/femu_cli
	sh scripts/run-suites.sh ./build/test_main

test-serial: test-fs-grpc-wire test-win32-poll test-event-loop-poll test-spawn test-auth-attribute-numbers test-auth-updated-settings test-fn-remote-config
	@if command -v node >/dev/null 2>&1; then node --test tools/runner-node/femu_isolation.test.mjs tools/runner-node/femu_runner.test.mjs tools/runner-node/femu_task_deadline.test.mjs tools/runner-node/femu_task_identity.test.mjs tools/conformance/storage-probe-audit.test.mjs; fi
	@$(MAKE) --no-print-directory -j$(JOBS) build/test_main build/femu_cli
	./build/test_main

# The sanitizer build is incremental too, under its own object tree.
SAN_OBJ_ROOT := build/obj/asan-$(notdir $(firstword $(SAN_CC)))
SAN_OBJS := $(patsubst %.c,$(SAN_OBJ_ROOT)/%.o,$(LIB_SRCS) test/test_main.c test/test_tu_pubsub.c test/test_tu_rtdb.c test/test_tu_cov.c test/test_hosting.c test/test_functions_python.c test/test_eventarc.c)

$(SAN_OBJ_ROOT)/%.o: %.c
	@mkdir -p $(dir $@)
	$(SAN_CC) $(SAN_CFLAGS) -DFEMU_TEST_ALLOC_COUNTERS=1 $(CPPFLAGS) -MMD -MP -c $< -o $@

-include $(wildcard $(SAN_OBJS:.o=.d))

build/test_main_asan: $(SAN_OBJS)
	@mkdir -p build
	$(SAN_CC) $(SAN_CFLAGS) $(SAN_OBJS) $(LDFLAGS) $(LDLIBS) $(SAN_LDLIBS) -o build/test_main_asan

# The live Functions E2E suites spawn build/femu_cli and the Node worker, so the release CLI must exist too.
# CI and the release run the suites through this target, so it takes the Python runner's tests along.
test-asan: test-python-runner
	@$(MAKE) --no-print-directory -j$(JOBS) build/test_main_asan build/femu_cli
	ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 sh scripts/run-suites.sh ./build/test_main_asan

TSAN_OBJ_ROOT := build/obj/tsan-$(notdir $(firstword $(SAN_CC)))
TSAN_CLI_OBJ_ROOT := $(TSAN_OBJ_ROOT)$(if $(filter release,$(CLI_MODE)),-release)
TSAN_OBJS := $(patsubst %.c,$(TSAN_OBJ_ROOT)/%.o,$(LIB_SRCS) test/test_main.c test/test_tu_pubsub.c test/test_tu_rtdb.c test/test_tu_cov.c test/test_hosting.c test/test_functions_python.c test/test_eventarc.c)
TSAN_CLI_OBJS := $(patsubst %.c,$(TSAN_CLI_OBJ_ROOT)/cli/%.o,$(CLI_SRCS))
TSAN_CLI_MODE_STAMP := build/.femu_cli_tsan.mode

$(TSAN_CLI_OBJ_ROOT)/cli/%.o: %.c
	@mkdir -p $(dir $@)
	$(SAN_CC) $(TSAN_CFLAGS) $(CPPFLAGS) -MMD -MP -c $< -o $@

$(TSAN_OBJ_ROOT)/%.o: %.c
	@mkdir -p $(dir $@)
	$(SAN_CC) $(TSAN_CFLAGS) -DFEMU_TEST_ALLOC_COUNTERS=1 $(CPPFLAGS) -MMD -MP -c $< -o $@

-include $(wildcard $(TSAN_OBJS:.o=.d) $(TSAN_CLI_OBJS:.o=.d))

build/test_main_tsan: $(TSAN_OBJS)
	@mkdir -p build
	$(SAN_CC) $(TSAN_CFLAGS) $(TSAN_OBJS) $(LDFLAGS) $(LDLIBS) $(SAN_LDLIBS) -o build/test_main_tsan

.PHONY: $(TSAN_CLI_MODE_STAMP).check
$(TSAN_CLI_MODE_STAMP).check:
	@mkdir -p build
	@if [ "$$(cat $(TSAN_CLI_MODE_STAMP) 2>/dev/null)" != "$(CLI_MODE)" ]; then printf '%s\n' "$(CLI_MODE)" > $(TSAN_CLI_MODE_STAMP); fi

$(TSAN_CLI_MODE_STAMP): $(TSAN_CLI_MODE_STAMP).check

build/femu_cli_tsan: $(TSAN_CLI_OBJS) $(TSAN_CLI_MODE_STAMP)
	@mkdir -p build
	$(SAN_CC) $(TSAN_CFLAGS) $(TSAN_CLI_OBJS) $(LDFLAGS) $(LDLIBS) $(SAN_LDLIBS) -o build/femu_cli_tsan

test-tsan:
	@$(MAKE) --no-print-directory -j$(JOBS) build/test_main_tsan build/femu_cli_tsan
	TSAN_OPTIONS=halt_on_error=1 sh scripts/run-suites.sh ./build/test_main_tsan

# Runs the whole suite and fails if anything allocated is never freed (macOS: leaks --atExit; elsewhere LSan).
test-leaks:
	@$(MAKE) --no-print-directory -j$(JOBS) build/test_main build/test_main_asan build/femu_cli
	sh scripts/run-leaks.sh

# Fuzz replay binaries: the library is compiled once under ASan+UBSan and each target links its own harness.
FUZZ_TARGETS := json http1 h2_grpc grpc_dispatch re2 cel functions ws
FUZZ_TARGETS += pubsub
FUZZ_TARGETS += ps_pb
FUZZ_TARGETS += pwhash
FUZZ_TARGETS += rtdb_regex
FUZZ_TARGETS += ps_registry
FUZZ_TARGETS += ps_delivery
FUZZ_TARGETS += rtdb_json
FUZZ_TARGETS += ps_net
FUZZ_TARGETS += rtdb_rest
FUZZ_TARGETS += ui_path
FUZZ_TARGETS += rtdb_rules
FUZZ_TARGETS += rtdb_rules_eval
FUZZ_TARGETS += fs_webchannel
FUZZ_TARGETS += toml
FUZZ_TARGETS += h2_conn
FUZZ_TARGETS += fs_json_syntax rest_json
FUZZ_OBJ_ROOT := build/obj/fuzz-$(notdir $(firstword $(SAN_CC)))
$(SAN_OBJ_ROOT)/native/cel/femu_cel.o $(FUZZ_OBJ_ROOT)/native/cel/femu_cel.o: SAN_CFLAGS += -ffp-contract=off
FUZZ_LIB_OBJS := $(patsubst %.c,$(FUZZ_OBJ_ROOT)/%.o,$(LIB_SRCS))

$(FUZZ_OBJ_ROOT)/%.o: %.c
	@mkdir -p $(dir $@)
	$(SAN_CC) $(SAN_CFLAGS) $(CPPFLAGS) -MMD -MP -c $< -o $@

$(FUZZ_OBJ_ROOT)/harness_%.o: test/fuzz/fuzz_targets.c
	@mkdir -p $(dir $@)
	$(SAN_CC) $(SAN_CFLAGS) -DFEMU_FUZZ_STANDALONE -DFEMU_FUZZ_TARGET_$(shell echo $* | tr a-z A-Z) $(CPPFLAGS) -MMD -MP -c $< -o $@

-include $(wildcard $(FUZZ_LIB_OBJS:.o=.d) $(patsubst %,$(FUZZ_OBJ_ROOT)/harness_%.d,$(FUZZ_TARGETS)))
# The included dependency files are by-products of compilation, never targets: without this, make tries to remake
# `harness_<t>.d` through the built-in `%: %.o` link rule and compiles a bogus `harness_<t>.d.o`.
%.d: ;

build/fuzz/replay_%: $(FUZZ_LIB_OBJS) $(FUZZ_OBJ_ROOT)/harness_%.o
	@mkdir -p build/fuzz
	$(SAN_CC) $(SAN_CFLAGS) $^ $(LDFLAGS) $(LDLIBS) $(SAN_LDLIBS) -o $@

fuzz-replay-bins: $(patsubst %,build/fuzz/replay_%,$(FUZZ_TARGETS))

# Replays the committed fuzz corpus (test/fuzz/corpus) under ASan+UBSan; needs only the system compiler.
fuzz-replay:
	sh scripts/run-fuzz.sh replay

# Coverage-guided libFuzzer exploration of every target for FUZZ_SECONDS each (needs an LLVM with libFuzzer).
fuzz:
	sh scripts/run-fuzz.sh fuzz $(FUZZ_SECONDS)

.PHONY: conformance-proto-grpc
conformance-proto-grpc: build/femu_cli
	PYTHONDONTWRITEBYTECODE=1 uv run --with hpack==4.2.0 python test/conformance/proto_grpc_conformance.py $(PROTO_GRPC_ARGS)

.PHONY: diff-proto-conformance
diff-proto-conformance: build/femu_cli
	cargo run --release --locked --target-dir "$(QUERY_ORACLE_DIR)" --manifest-path "$$(python3 -B scripts/diff-oracle-manifest.py)" -- proto-conformance ./build/femu_cli $(PROTO_ARGS)

# The conformance report lists the two reference-free checks as targets of their own, so there diff-test leaves them out.
diff-test: build/femu_cli $(if $(FEMU_REPORT_TARGET),,diff-pipeline-double) $(if $(FEMU_FIREEMU_REFERENCE),diff-rtdb-0800 diff-pipeline-refusals diff-reload-supervisor)
	sh scripts/run-diff-test.sh

.PHONY: diff-reload-supervisor
conformance-reference: diff-reload-supervisor
diff-reload-supervisor: build/femu_cli
	@test -x "$(FEMU_FIREEMU_REFERENCE)" || { echo "Set FEMU_FIREEMU_REFERENCE to the Rust fireemu executable" >&2; exit 1; }
	@if [ -n "$(FEMU_REFERENCE_REPO)" ]; then sh scripts/check-reference-fresh.sh "$(FEMU_REFERENCE_REPO)" "$(FEMU_FIREEMU_REFERENCE)"; fi
	python3 -B test/differential/reload_supervisor.py build/femu_cli "$(FEMU_FIREEMU_REFERENCE)"

.PHONY: diff-pipeline-double diff-rtdb-0800 diff-pipeline-refusals
diff-pipeline-refusals: build/femu_cli
	python3 -B test/differential/firestore_enterprise_pipeline.py build/femu_cli "$(FEMU_FIREEMU_REFERENCE)" --double-only

build/pipeline-double: tools/conformance-oracle/src/pipeline_double.rs
	@mkdir -p build
	rustc --edition=2021 -O $< -o $@

diff-pipeline-double: build/femu_cli build/pipeline-double
	python3 -B test/differential/pipeline_double.py build/femu_cli build/pipeline-double $(PIPELINE_DOUBLE_ARGS)

diff-rtdb-0800: build/femu_cli
	python3 -B test/differential/rtdb_0800.py "$(FEMU_FIREEMU_REFERENCE)" build/femu_cli

.PHONY: diff-cel-fuzz
# Firestore value order on generated and nudged values, against the reference's canonical_cmp.
diff-order-fuzz: build/femu_cli
	cargo run --release --locked --target-dir "$(QUERY_ORACLE_DIR)" --manifest-path "$$(python3 -B scripts/diff-oracle-manifest.py)" -- order-fuzz ./build/femu_cli --seeds $(or $(ORDER_FUZZ_SEEDS),1,2,3,4,5) --pairs $(or $(ORDER_FUZZ_PAIRS),20000)
	cargo run --release --locked --target-dir "$(QUERY_ORACLE_DIR)" --manifest-path "$$(python3 -B scripts/diff-oracle-manifest.py)" -- order-fuzz ./build/femu_cli --pict verification/pict/order-value-pairs.tsv

# The B-tree against a BTreeMap model with short, long-prefix and binary keys.
diff-btree-fuzz: build/femu_cli
	cargo run --release --locked --target-dir "$(QUERY_ORACLE_DIR)" --manifest-path "$$(python3 -B scripts/diff-oracle-manifest.py)" -- btree-fuzz ./build/femu_cli --seeds $(or $(BTREE_FUZZ_SEEDS),1,2,3,4,5) --steps $(or $(BTREE_FUZZ_STEPS),20000)

diff-cel-fuzz: build/femu_cli
	cargo run --release --locked --target-dir "$(QUERY_ORACLE_DIR)" --manifest-path "$$(python3 -B scripts/diff-oracle-manifest.py)" -- cel-fuzz ./build/femu_cli --count $(or $(CEL_FUZZ_COUNT),5000) --seed $(or $(CEL_FUZZ_SEED),1)

# The wire comparison uses the Rust daemon executable, separate from the core diff oracle.
diff-test-firestore-pipeline: build/femu_cli
	@test -x "$(FEMU_FIREEMU_REFERENCE)" || { echo "Set FEMU_FIREEMU_REFERENCE to the Rust fireemu executable" >&2; exit 1; }
	@if [ -n "$(FEMU_REFERENCE_REPO)" ]; then sh scripts/check-reference-fresh.sh "$(FEMU_REFERENCE_REPO)" "$(FEMU_FIREEMU_REFERENCE)"; fi
	python3 test/differential/firestore_standard_pipeline.py build/femu_cli "$(FEMU_FIREEMU_REFERENCE)"

.PHONY: diff-test-firestore-rest-h2c
diff-test-firestore-rest-h2c: build/femu_cli
	@test -x "$(FEMU_FIREEMU_REFERENCE)" || { echo "Set FEMU_FIREEMU_REFERENCE to the Rust fireemu executable" >&2; exit 1; }
	@if [ -n "$(FEMU_REFERENCE_REPO)" ]; then sh scripts/check-reference-fresh.sh "$(FEMU_REFERENCE_REPO)" "$(FEMU_FIREEMU_REFERENCE)"; fi
	python3 -B test/differential/firestore_rest_h2c.py build/femu_cli "$(FEMU_FIREEMU_REFERENCE)"

# Use the same Rust checkout for the executable, fixtures and Functions SDK.
# Interleave CLI checks between bursts of short-lived loopback connections so local ports can be reused.
.PHONY: public-rest-ready public-rest-core public-rest-functions public-rest-dotenv
diff-test-public-rest: public-rest-dotenv public-rest-core public-rest-functions

PORTCTL ?= $(HOME)/.agents/skills/port-registry/scripts/portctl.py
public-rest-dotenv: public-rest-ready
	$(PICT_CHECK) verification/pict/functions-dotenv-unquoted-space.pict verification/pict/functions-dotenv-unquoted-space.seed.tsv verification/pict/functions-dotenv-unquoted-space.tsv
	python3 -B test/differential/functions_dotenv_unquoted_space.py --native build/femu_cli --reference "$(PUBLIC_REST_REFERENCE)" --node-modules "$(FEMU_REFERENCE_REPO)/conformance/node_modules" --portctl "$(PORTCTL)"
	@echo "[public-rest] ok functions_dotenv_unquoted_space.py"

PUBLIC_REST_REFERENCE = $(or $(FEMU_FIREEMU_REFERENCE),$(FEMU_REFERENCE_REPO)/target/debug/fireemu)

public-rest-ready: build/femu_cli
	@test -n "$(FEMU_REFERENCE_REPO)" && test -x "$(PUBLIC_REST_REFERENCE)" || { echo "Set FEMU_REFERENCE_REPO to a Rust checkout with a debug fireemu build" >&2; exit 1; }
	@sh scripts/check-reference-fresh.sh "$(FEMU_REFERENCE_REPO)" "$(PUBLIC_REST_REFERENCE)"

public-rest-core: public-rest-ready
	@set -e; repo="$(FEMU_REFERENCE_REPO)"; rust="$(PUBLIC_REST_REFERENCE)"; \
	queue_pr() { id="$$1"; shift; printf '%s\0' "$$id" "$$#" "$$@"; }; run_pr() { queue_pr "$$@"; }; \
	FIREEMU_RUNNER_NODE="$${FIREEMU_RUNNER_NODE:-$$repo/tools/runner-node/index.mjs}"; export FIREEMU_RUNNER_NODE; \
	python3 scripts/gen-config-show-schema.py --reference "$$repo" --check; \
	env -u MAKEFLAGS -u MFLAGS python3 -B scripts/gen-auth-lowercase.py --check --reference "$$repo"; \
	python3 -B scripts/gen-pipeline-shapes.py --check --reference "$$repo"; \
	{ for name in remote_config hosting cli_up_banner cli_output_all cli_hub_clients cli_doctor cli_init_help cli_exec cli_config cli_seed control_browser_refusal functions_control_headers firestore_rest_names firestore_exact_sum firestore_read_diagnostics firestore_read_floor firestore_rules_compile_errors firestore_http_boundaries firestore_rest_parse_errors firestore_rest_json_syntax rest_json_errors firestore_webchannel_multi firestore_webchannel_capacity firestore_listen_refresh named_listen named_db_scope firestore_listen_ids firestore_listen_query firestore_listen_filter firestore_listen_unary firestore_rest_unary firestore_partition_unary firestore_grpc_partition firestore_webchannel_document firestore_transaction_errors firestore_rest_field_masks firestore_rest_preconditions firestore_rest_write_shapes firestore_write_mask_variants firestore_rest_value_errors firestore_rest_path_escapes cli_only ui_functions_console ui_service_selection ui_pubsub_database exec_selected_hosts firebase_project_alias cli_port_flags cli_config_number cli_config_cap functions_isolation_config cli_toml_number cli_toml_text cli_mfa_toml cli_cors_toml clock_calendar_duration clock_calendar_target clock_preview named_calendar named_session_clock_advance cli_source_display config_show_views config_show_schema config_show_text config_show_appcheck cli_accounts_document cli_mfa_year storage_copy_generation storage_language storage_version_target storage_793_list storage_entry storage_default_capture storage_declared_bucket storage_selected_listener storage_gcs_cancel_id storage_resumable_spill_shared storage_config_port storage_metadata_blank storage_disposition storage_form_upload storage_metadata_controls storage_xml_put_delete storage_raw_route storage_default_encoding storage_metadata_put storage_upload_empty storage_upload_type storage_type_readback storage_multipart_type storage_metadata_type_size listener_selection cli_auth_file_attributes cli_auth_attribute_numbers auth_attributes_text auth_attribute_precedence config_show_daemon appcheck_config_metadata appcheck_runtime_ids appcheck_config_fields appcheck_config_text appcheck_service_fields auth_signup_display auth_signin_config auth_authorized_domains auth_token_flags auth_require_api_key auth_multitenant_config auth_password_policy auth_totp_config firestore_listen_stream_lifetime firestore_location_limits auth_quota_config auth_blocking_config firestore_enforce_limits functions_blocking_token rules_denial_log auth_overrides auth_tenants auth_providers_seed auth_signup_quota auth_multi_api_key firestore_bulk_delete events_config network_hosts busy_ports hosting_config firestore_export_import ui_mint_token daemon_ui_port daemon_hub pubsub_rest_unsigned pubsub_named_control pubsub_project_reset pubsub_snapshot_clock http1_rfc9112_errors auth_provider_configs_emulator functions_blocking_signer; do \
		queue_pr "$$name.py" env FEMU_FUNCTIONS_SDK="$$repo/conformance/node_modules" python3 "test/differential/$$name.py" build/femu_cli "$$rust"; \
	done; \
	run_pr firestore_enterprise_pipeline.py#offset-only python3 -B test/differential/firestore_enterprise_pipeline.py build/femu_cli "$$rust" --offset-only; \
	run_pr firestore_enterprise_pipeline_grpc.py#offset-only python3 -B test/differential/firestore_enterprise_pipeline_grpc.py build/femu_cli "$$rust" --offset-only; \
	run_pr firestore_enterprise_pipeline.py#sort-name-only python3 -B test/differential/firestore_enterprise_pipeline.py build/femu_cli "$$rust" --sort-name-only; \
	run_pr firestore_enterprise_pipeline_grpc.py#sort-name-only python3 -B test/differential/firestore_enterprise_pipeline_grpc.py build/femu_cli "$$rust" --sort-name-only; \
	run_pr firestore_enterprise_pipeline.py#remove-only python3 -B test/differential/firestore_enterprise_pipeline.py build/femu_cli "$$rust" --remove-only; \
	run_pr firestore_enterprise_pipeline_grpc.py#remove-only python3 -B test/differential/firestore_enterprise_pipeline_grpc.py build/femu_cli "$$rust" --remove-only; \
	run_pr auth_mfa_config_show.py python3 -B test/differential/auth_mfa_config_show.py build/femu_cli "$$rust" --show-only; \
	run_pr firestore_batch_write.py python3 test/differential/firestore_batch_write.py build/femu_cli "$$rust" --conformance "$$repo/conformance"; \
	run_pr firestore_grpc_readtime.py python3 -B test/differential/firestore_grpc_readtime.py build/femu_cli "$$rust"; \
	run_pr firestore_created_readtime.py python3 -B test/differential/firestore_created_readtime.py --c build/femu_cli --rust "$$rust"; \
	run_pr firestore_batchget_clock.py python3 -B test/differential/firestore_batchget_clock.py --c build/femu_cli --rust "$$rust"; \
	run_pr firestore_oneof.py python3 -B test/differential/firestore_oneof.py build/femu_cli "$$rust"; \
	run_pr firestore_malformed_requests.py python3 -B test/differential/firestore_malformed_requests.py build/femu_cli "$$rust"; \
	run_pr firestore_query_diagnostics.py python3 test/differential/firestore_query_diagnostics.py build/femu_cli "$$rust" "$$repo"; \
	run_pr cli_auth_phone_accounts.py python3 test/differential/cli_auth_phone_accounts.py --native build/femu_cli --reference "$$rust"; \
	run_pr auth_lookup_string_selectors.py python3 test/differential/auth_lookup_string_selectors.py --native build/femu_cli --reference "$$rust"; \
	run_pr test_auth_batch_transport.py python3 -B test/differential/test_auth_batch_transport.py; \
	run_pr test_pubsub_unsigned_transport.py python3 -B test/differential/test_pubsub_unsigned_transport.py; \
	run_pr auth_mfa_import_display.py python3 -B test/differential/auth_mfa_import_display.py --native build/femu_cli --reference "$$rust"; \
	run_pr auth_batch_row_shapes.py python3 -B test/differential/auth_batch_row_shapes.py --native build/femu_cli --reference "$$rust"; \
	run_pr auth_batch_millis.py python3 -B test/differential/auth_batch_millis.py --native build/femu_cli --reference "$$rust"; \
	run_pr auth_batch_sanity.py python3 -B test/differential/auth_batch_sanity.py --native build/femu_cli --reference "$$rust"; \
	run_pr auth_batch_priority.py python3 -B test/differential/auth_batch_priority.py --native build/femu_cli --reference "$$rust"; \
	run_pr auth_batch_options.py python3 -B test/differential/auth_batch_options.py --native build/femu_cli --reference "$$rust"; \
	run_pr auth_email_case.py python3 -B test/differential/auth_email_case.py --native build/femu_cli --reference "$$rust"; \
	run_pr auth_admin_query.py python3 -B test/differential/auth_admin_query.py --native build/femu_cli --reference "$$rust"; \
	run_pr auth_email_links.py python3 -B test/differential/auth_email_links.py --native build/femu_cli --reference "$$rust"; \
	run_pr cli_auth_file_defaults.py python3 -B test/differential/cli_auth_file_defaults.py --native build/femu_cli --reference "$$rust"; \
	run_pr cli_auth_updated_settings.py python3 -B test/differential/cli_auth_updated_settings.py --native build/femu_cli --reference "$$rust"; \
	run_pr cli_auth_file_providers.py python3 -B test/differential/cli_auth_file_providers.py build/femu_cli "$$rust"; \
	run_pr cli_auth_activity_times.py python3 -B test/differential/cli_auth_activity_times.py --native build/femu_cli --reference "$$rust"; \
	run_pr cli_auth_mfa_artifact.py python3 -B test/differential/cli_auth_mfa_artifact.py --native build/femu_cli --reference "$$rust"; \
	run_pr cli_auth_exact_sidecar.py python3 -B test/differential/cli_auth_exact_sidecar.py --native build/femu_cli --reference "$$rust"; \
	run_pr cli_auth_action.py python3 -B test/differential/cli_auth_action.py; \
	run_pr cli_auth_file_roundtrip.py python3 -B test/differential/cli_auth_file_roundtrip.py --native build/femu_cli --reference "$$rust"; \
	run_pr auth_provider_display_types.py python3 test/differential/auth_provider_display_types.py --native build/femu_cli --reference "$$rust"; \
	run_pr auth_provider_display.py python3 test/differential/auth_provider_display.py --native build/femu_cli --reference "$$rust"; \
	run_pr auth_batch_primary_phones.py python3 test/differential/auth_batch_primary_phones.py --native build/femu_cli --reference "$$rust"; \
	run_pr cli_auth_shared_phone_writes.py python3 test/differential/cli_auth_shared_phone_writes.py --native build/femu_cli --reference "$$rust"; \
	run_pr rtdb_filtered_events.py python3 test/differential/rtdb_filtered_events.py "$$rust" build/femu_cli; \
	run_pr rtdb_ws.py python3 test/differential/rtdb_ws.py "$$rust" build/femu_cli; \
	run_pr rtdb_lp.py python3 test/differential/rtdb_lp.py "$$rust" build/femu_cli; \
	run_pr rtdb_coverage.py python3 test/differential/rtdb_coverage.py "$$rust" build/femu_cli; \
	run_pr tasks_get_lifecycle.py python3 test/differential/tasks_get_lifecycle.py "$$repo" --native build/femu_cli --reference "$$rust"; \
	printf 'end\0'; } | python3 -B scripts/run-public-rest.py

public-rest-functions: public-rest-ready
	@set -e; repo="$(FEMU_REFERENCE_REPO)"; rust="$(PUBLIC_REST_REFERENCE)"; \
	queue_pr() { id="$$1"; shift; printf '%s\0' "$$id" "$$#" "$$@"; }; run_pr() { queue_pr "$$@"; }; \
	FIREEMU_RUNNER_NODE="$${FIREEMU_RUNNER_NODE:-$$repo/tools/runner-node/index.mjs}"; export FIREEMU_RUNNER_NODE; \
	if command -v volta >/dev/null 2>&1; then real_node="$$(volta which node 2>/dev/null || true)"; if [ -n "$$real_node" ]; then PATH="$$(dirname "$$real_node"):$$PATH"; export PATH; fi; fi; \
	{ run_pr daemon_logging.py env FEMU_FUNCTIONS_SDK="$$repo/conformance/node_modules" python3 -B test/differential/daemon_logging.py build/femu_cli "$$rust"; \
	run_pr nul_input.py python3 -B test/differential/nul_input.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr hosting-functions-sdk python3 -B test/differential/hosting.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr eventarc.py python3 -B test/differential/eventarc.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_python.py env FIREEMU_REFERENCE="$$rust" python3 -B test/differential/functions_python.py; \
	run_pr functions_outbox_progress.py python3 -B test/differential/functions_outbox_progress.py build/femu_cli "$$repo/conformance/node_modules"; \
	run_pr functions_outbox_records.py python3 test/differential/functions_outbox_records.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr firebase_listener_ports.py python3 -B test/differential/firebase_listener_ports.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_storage_endpoint.py python3 -B test/differential/functions_storage_endpoint.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_control_failure_counters.py python3 -B test/differential/functions_control_failure_counters.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_selected_hosts.py python3 -B test/differential/functions_selected_hosts.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_worker.py python3 -B test/differential/functions_worker.py build/femu_cli "$$repo/conformance/node_modules"; \
	run_pr functions_sdk_runtime.py python3 -B test/differential/functions_sdk_runtime.py build/femu_cli "$$repo/conformance/node_modules"; \
	run_pr functions_isolation.py python3 -B test/differential/functions_isolation.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_isolation_status.py python3 -B test/differential/functions_isolation_status.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_isolation_manifest.py python3 -B test/differential/functions_isolation_manifest.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_isolation_cold_clock.py python3 -B test/differential/functions_isolation_cold_clock.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_task_run_now.py python3 -B test/differential/functions_task_run_now.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_task_manual_state.py python3 -B test/differential/functions_task_manual_state.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_event_concurrency.py python3 -B test/differential/functions_event_concurrency.py build/femu_cli; \
	run_pr functions_retry_idle.py python3 -B test/differential/functions_retry_idle.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_json_publish.py python3 -B test/differential/functions_json_publish.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_provision.py python3 -B test/differential/functions_provision.py build/femu_cli "$$rust"; \
	run_pr functions_scheduled_topic.py python3 -B test/differential/functions_scheduled_topic.py build/femu_cli "$$rust"; \
	run_pr functions_subscription.py python3 -B test/differential/functions_subscription.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_schedule_publish.py python3 -B test/differential/functions_schedule_publish.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_schedule_retry_display.py python3 -B test/differential/functions_schedule_retry_display.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_public_publish.py python3 -B test/differential/functions_public_publish.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_publish_capacity.py python3 -B test/differential/functions_publish_capacity.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_schedule_zone.py python3 -B test/differential/functions_schedule_zone.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_schedule_limits.py python3 -B test/differential/functions_schedule_limits.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_schedule_retry.py python3 -B test/differential/functions_schedule_retry.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_scheduler_zone_config.py python3 -B test/differential/functions_scheduler_zone_config.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_firestore_mask.py python3 -B test/differential/functions_firestore_mask.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_publish_check.py python3 -B test/differential/functions_publish_check.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_retry_defaults.py python3 -B test/differential/functions_retry_defaults.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_retry_gaps.py python3 -B test/differential/functions_retry_gaps.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_clock_mode.py python3 -B test/differential/functions_clock_mode.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_cors.py env FIREEMU_TEST_NODE_MODULES="$$repo/conformance/node_modules" python3 -B test/differential/functions_cors.py build/femu_cli; \
	run_pr functions_passthrough.py python3 -B test/differential/functions_passthrough.py build/femu_cli; \
	run_pr functions_unserved.py python3 -B test/differential/functions_unserved.py build/femu_cli "$$rust"; \
	run_pr functions_products.py python3 -B test/differential/functions_products.py build/femu_cli "$$rust"; \
	run_pr functions_remote_publish.py python3 -B test/differential/functions_remote_publish.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_publish_ids.py python3 -B test/differential/functions_publish_ids.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_task_lookup.py python3 -B test/differential/functions_task_lookup.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_task_route.py python3 -B test/differential/functions_task_route.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_control_view.py python3 -B test/differential/functions_control_view.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_await_options.py python3 -B test/differential/functions_await_options.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_named_wait.py python3 -B test/differential/functions_named_wait.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr storage_event_data.py python3 -B test/differential/storage_event_data.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_schedule_precision.py python3 -B test/differential/functions_schedule_precision.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_schedule_order.py python3 -B test/differential/functions_schedule_order.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	run_pr functions_ui_history.py python3 test/differential/functions_ui_history.py build/femu_cli "$$rust" "$$repo/conformance/node_modules"; \
	printf 'end\0'; } | python3 -B scripts/run-public-rest.py

bench: build/femu_cli
	sh scripts/run-bench.sh

# RS256, CRC-32C and HPACK Huffman in processor time (no port, no reference build).
.PHONY: bench-wire-crypto
bench-wire-crypto: build/bench-wire-crypto
	./build/bench-wire-crypto
build/bench-wire-crypto: $(OBJ_ROOT)/cli/bench/wire_crypto.o $(CONFORMANCE_LIB_OBJS)
	$(CC) $(CFLAGS) $^ $(LDFLAGS) $(STRIP_LDFLAGS) $(LDLIBS) -o $@
-include $(OBJ_ROOT)/cli/bench/wire_crypto.d

# Compile the capture path in isolation so every allocation can be observed and failed independently.
.PHONY: test-storage-capture storage-capture-bin storage-capture-asan-bin mutation-storage-capture
CAPTURE_FLAGS := -ffunction-sections -fdata-sections
ifeq ($(shell uname -s),Darwin)
CAPTURE_FLAGS += -Wl,-dead_strip
else
CAPTURE_FLAGS += -Wl,--gc-sections
endif

storage-capture-bin:
	@mkdir -p build
	$(CC) $(CFLAGS) $(CPPFLAGS) $(CAPTURE_FLAGS) $(CAPTURE_MUTATION_FLAGS) test/test_storage_capture_faults.c $(LDFLAGS) -o build/test_storage_capture

storage-capture-asan-bin:
	@mkdir -p build
	$(SAN_CC) $(SAN_CFLAGS) $(CPPFLAGS) $(CAPTURE_FLAGS) $(CAPTURE_MUTATION_FLAGS) test/test_storage_capture_faults.c $(LDFLAGS) -o build/test_storage_capture_asan

test-storage-capture: storage-capture-bin storage-capture-asan-bin
	./build/test_storage_capture
	ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ./build/test_storage_capture_asan

# A constant mutant can leave a local variable unused. Keep that warning visible and let the tests judge the mutant.
mutation-storage-capture:
	@mkdir -p build
	@set -eu; src=native/services/femu_session_scope.c; \
	first=$$(awk '/^static bool exclude_named_key\(/ {print NR}' "$$src"); \
	last=$$(awk '/^bool femu_session_scope_carry_named\(/ {print NR-1}' "$$src"); \
	test -n "$$first" && test -n "$$last" && test "$$first" -lt "$$last" || exit 1; \
	"$${TMTC_EXE:-tmtc}" analyze --no-config --source-only --deterministic --lines "$$src:$$first-$$last" \
	  --build-cmd 'make storage-capture-bin CAPTURE_MUTATION_FLAGS=-Wno-error=unused-variable' --test-cmd './build/test_storage_capture' \
	  --sanitizer-build-cmd 'make storage-capture-asan-bin CAPTURE_MUTATION_FLAGS=-Wno-error=unused-variable' \
	  --sanitizer-test-cmd 'ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./build/test_storage_capture_asan' \
	  --parse-arg -std=c11 $(foreach arg,$(CPPFLAGS),--parse-arg $(arg)) -j 3 --format json --out build/storage-capture-mutation.json

.PHONY: listen-backlog-bin listen-backlog-proof mutation-listen-backlog
# Compile the same queue checks without rebuilding the all-services test driver for each mutant.
listen-backlog-bin:
	@mkdir -p build
	$(CC) $(CFLAGS) $(CPPFLAGS) $(LISTEN_MUTATION_FLAGS) test/test_listen_backlog.c native/wire/generated/FemuWireSpec.c $(LDFLAGS) -o build/test_listen_backlog

listen-backlog-proof:
	cbmc $(CPPFLAGS) --bounds-check --pointer-check --signed-overflow-check --div-by-zero-check \
	  --unwinding-assertions --malloc-may-fail --malloc-fail-null --unwind 8 --unsigned-overflow-check \
	  --memory-leak-check --function proof_listen_backlog verification/cbmc/verify_listen_backlog.c

mutation-listen-backlog:
	@mkdir -p build
	@set -eu; src=native/io/femu_listen_backlog.h; \
	flags="-Wno-error=unused-variable -Wno-error=unused-parameter"; \
	if $(CC) --version | grep -qi clang; then flags="$$flags -Wno-error=tautological-overlap-compare"; fi; \
	"$${TMTC_EXE:-tmtc}" analyze --no-config --source-only --deterministic --lines "$$src:1-$$(awk 'END {print NR}' "$$src")" \
	  --build-cmd "make listen-backlog-bin LISTEN_MUTATION_FLAGS='$$flags'" \
	  --test-cmd 'make listen-backlog-proof >build/listen-backlog-proof.log && ./build/test_listen_backlog' \
	  --sanitizer-build-cmd "make listen-backlog-bin CC='$(SAN_CC)' CFLAGS='$(SAN_CFLAGS)' LISTEN_MUTATION_FLAGS='$$flags'" \
	  --sanitizer-test-cmd 'ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ./build/test_listen_backlog' \
	  --parse-arg -std=c11 $(foreach arg,$(CPPFLAGS),--parse-arg $(arg)) -j 2 --timeout 60 --format json --out build/listen-backlog-mutation.json

verify-fstar:
	sh scripts/verify-fstar.sh

verify-pal:
	sh scripts/verify-pal.sh

verify-cbmc:
	sh scripts/verify-cbmc.sh

verify-smt:
	sh scripts/verify-smt.sh

# Before a release: the equality of the byte scans, a search for better forms, and the callers' times against BASE.
.PHONY: superopt
superopt:
	FEMU_REQUIRE_PEQUIV=1 sh scripts/verify-smt.sh
	sh scripts/superopt.sh search
	sh scripts/superopt.sh bench $(BASE)

verify-tla:
	sh scripts/verify-tla.sh

verify-pict:
	sh scripts/verify-pict.sh

verify-mutation:
	sh scripts/verify-mutation.sh

# Every layer in parallel, with content-addressed caches (pass VERIFY_ARGS=--no-cache to re-verify everything).
.PHONY: test-cbmc-program
test-cbmc-program:
	python3 -B test/cbmc_program_scan.py
	python3 -B test/cbmc_program_cache.py

verify-all:
	sh scripts/verify-all.sh $(VERIFY_ARGS)

# The same gates one after another (plain make dependencies; useful when debugging a single failing layer).
ifneq ($(filter verify-all-serial,$(MAKECMDGOALS)),)
ifneq ($(FEMU_CBMC_ONLY),)
$(error verify-all-serial requires the entire CBMC registry. Unset FEMU_CBMC_ONLY)
endif
endif
verify-all-serial: test-cbmc-program verify-pict verify-tla verify-smt verify-fstar verify-pal verify-cbmc test test-asan fuzz-replay diff-test

clean:
	rm -rf build tools/diff-oracle/target

# Supply both WIN_ZLIB_CPPFLAGS and WIN_ZLIB_LIBS for gzip support.
WIN_CC ?= zig cc -target x86_64-windows-gnu
build/femu_cli.exe: export ZIG_GLOBAL_CACHE_DIR ?= $(CURDIR)/build/zig
WIN_ZLIB_CPPFLAGS ?=
WIN_ZLIB_LIBS ?=
ifeq ($(strip $(WIN_ZLIB_LIBS)),)
WIN_FEATURES := -DFEMU_NO_ZLIB
endif
WIN_ROOT := build/win32/$(if $(WIN_FEATURES),plain,zlib)/$(CLI_MODE)
TOML_CLI_OBJ := $(OBJ_ROOT)/cli/native/toml/femu_toml.o
CLI_OBJS += $(TOML_CLI_OBJ)
WIN_OBJS := $(CLI_OBJS:$(OBJ_ROOT)/cli/%=$(WIN_ROOT)/%) $(WIN_ROOT)/native/os/femu_win32_compat.o
-include $(wildcard $(WIN_OBJS:.o=.d))
# -Os for either compiler: GCC has -Oz only from version 12.
$(patsubst %.c,$(WIN_ROOT)/%.o,$(COLD_SRCS)): COLD_OPT := -Os
$(WIN_ROOT)/%.o: %.c native/os/femu_win32_compat.h
	@mkdir -p $(dir $@)
	$(WIN_CC) $(CFLAGS) $(COLD_OPT) -ffunction-sections -fdata-sections $(CPPFLAGS) $(WIN_FEATURES) $(WIN_ZLIB_CPPFLAGS) -include native/os/femu_win32_compat.h -MMD -MP -c $< -o $@

.PHONY: win32-link
build/femu_cli.exe: $(WIN_OBJS) win32-link
	$(WIN_CC) $(WIN_LDFLAGS) -Wl,--gc-sections $(WIN_OBJS) $(WIN_ZLIB_LIBS) -lws2_32 -lbcrypt -lm -lpthread -o $@

.PHONY: test-win32-poll
test-win32-poll: build/test_win32_poll
	./build/test_win32_poll

build/test_win32_poll: test/test_win32_poll.c native/os/femu_win32_poll_policy.h native/runtime/pal.h
	@mkdir -p build
	$(CC) $(CFLAGS) -Inative/runtime -Inative/os test/test_win32_poll.c -o $@

.PHONY: test-spawn
ifeq ($(shell uname -s),Linux)
test-spawn: build/test_spawn_fallback

build/test_spawn_fallback: test/test_spawn.c native/os/femu_spawn.c native/os/femu_spawn.h native/os/femu_spawn_rules.h native/runtime/pal.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(CPPFLAGS) -DFEMU_SPAWN_TEST_FALLBACK test/test_spawn.c native/os/femu_spawn.c $(LDFLAGS) -o $@
endif

test-spawn: build/test_spawn
	./build/test_spawn
ifeq ($(shell uname -s),Linux)
	./build/test_spawn_fallback
endif

build/test_spawn: test/test_spawn.c native/os/femu_spawn.c native/os/femu_spawn.h native/os/femu_spawn_rules.h native/runtime/pal.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(CPPFLAGS) test/test_spawn.c native/os/femu_spawn.c $(LDFLAGS) -o $@

# The backend Windows waits with, built and driven on this system.
.PHONY: test-event-loop-poll
test-event-loop-poll: build/test_event_loop_poll
	./build/test_event_loop_poll

POLL_TEST_SRCS := test/test_event_loop_poll.c native/io/femu_event_loop.c native/io/femu_event_hub.c native/io/femu_wake.c native/os/femu_spawn.c
build/test_event_loop_poll: $(POLL_TEST_SRCS) native/os/femu_spawn.h native/os/femu_spawn_rules.h $(wildcard native/io/*.h) native/runtime/pal.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(CPPFLAGS) -DFEMU_EVENT_LOOP_POLL $(POLL_TEST_SRCS) $(LDFLAGS) $(LDLIBS) -o $@

# Google JSON refusal rendering is linked into tests only.
GOOGLE_JSON_TEST := native/json/femu_google_json.c test/test_google_json.c
GOOGLE_JSON_OBJS := $(patsubst %.c,$(OBJ_ROOT)/test/%.o,$(GOOGLE_JSON_TEST))
GOOGLE_JSON_SAN := $(patsubst %.c,$(SAN_OBJ_ROOT)/%.o,$(GOOGLE_JSON_TEST))
GOOGLE_JSON_TSAN := $(patsubst %.c,$(TSAN_OBJ_ROOT)/%.o,$(GOOGLE_JSON_TEST))
# The renderer now also belongs to the production JSON sources.
GOOGLE_JSON_OBJS := $(filter-out $(TEST_OBJS),$(GOOGLE_JSON_OBJS))
GOOGLE_JSON_SAN := $(filter-out $(SAN_OBJS),$(GOOGLE_JSON_SAN))
GOOGLE_JSON_TSAN := $(filter-out $(TSAN_OBJS),$(GOOGLE_JSON_TSAN))
TEST_OBJS += $(GOOGLE_JSON_OBJS)
SAN_OBJS += $(GOOGLE_JSON_SAN)
TSAN_OBJS += $(GOOGLE_JSON_TSAN)
-include $(wildcard $(GOOGLE_JSON_OBJS:.o=.d) $(GOOGLE_JSON_SAN:.o=.d) $(GOOGLE_JSON_TSAN:.o=.d))
build/test_main build/test_main_iter: $(GOOGLE_JSON_OBJS)
build/test_main_asan: $(GOOGLE_JSON_SAN)
build/test_main_tsan: $(GOOGLE_JSON_TSAN)

build/google_unit: $(GOOGLE_JSON_TEST) native/json/femu_google_json.h
	@mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -DGOOGLE_JSON_STANDALONE $(GOOGLE_JSON_TEST) -o $@

build/conformance/google_json.so: native/json/femu_google_json.c native/json/femu_google_json.h
	@mkdir -p build/conformance
	$(CC) $(CPPFLAGS) $(CFLAGS) -shared -fPIC $< -o $@

.PHONY: conformance-google-json
conformance: conformance-google-json
conformance-google-json: build/conformance/google_json.so
	$(WITH_DIFF_DEBUG) python3 test/conformance/compare_google_json.py $< @oracle@

.PHONY: diff-google-json
diff-test: $(if $(FEMU_FIREEMU_REFERENCE),diff-google-json)
diff-google-json: build/femu_cli
	python3 -B test/differential/google_json.py $< "$(PUBLIC_REST_REFERENCE)"
# femu_parse_f64 and femu_parse_f32 against Rust's str::parse, bit for bit, under ASan and UBSan (scripts/dec2flt-diff.sh).
.PHONY: dec2flt-diff
dec2flt-diff:
	sh scripts/dec2flt-diff.sh 12000000 1600000
	python3 -B scripts/test-dec2flt-diff.py build/dec2flt/diff

# ESF conformance uses only the base and JSON libraries.
.PHONY: conformance-json-esf
conformance: conformance-json-esf
build/conformance/json_esf_driver: $(patsubst %.c,$(OBJ_ROOT)/cli/%.o,test/conformance/json_esf_driver.c $(BASE_SRCS) $(JSON_SRCS))
	@mkdir -p build/conformance
	$(CC) $(CFLAGS) $^ $(LDFLAGS) -o $@

conformance-json-esf: build/conformance/json_esf_driver
	pict verification/pict/json-esf-diagnostics.pict /e:verification/pict/json-esf-diagnostics.seed.tsv > build/conformance/json-esf.tsv
	$(PICT_CHECK) verification/pict/json-esf-diagnostics.pict verification/pict/json-esf-diagnostics.seed.tsv build/conformance/json-esf.tsv
	$(WITH_DIFF_DEBUG) python3 -B test/conformance/compare_json_esf.py @oracle@

build/conformance/toml_raw_dump: $(OBJ_ROOT)/cli/test/conformance/toml_raw_dump.o $(CONFORMANCE_LIB_OBJS)
	@mkdir -p build/conformance
	$(CC) $(CFLAGS) $^ $(LDFLAGS) $(LDLIBS) -o $@
-include $(OBJ_ROOT)/cli/test/conformance/toml_raw_dump.d

# The production targets above expand their prerequisites before this section.
TOML_SRCS := native/toml/femu_toml.c
LIB_SRCS += $(TOML_SRCS)
TOML_TEST_OBJ := $(OBJ_ROOT)/test/native/toml/femu_toml.o
TOML_SAN_OBJ := $(SAN_OBJ_ROOT)/native/toml/femu_toml.o
TOML_TSAN_OBJ := $(TSAN_OBJ_ROOT)/native/toml/femu_toml.o
TOML_TSAN_CLI_OBJ := $(TSAN_OBJ_ROOT)/cli/native/toml/femu_toml.o
TOML_FUZZ_OBJ := $(FUZZ_OBJ_ROOT)/native/toml/femu_toml.o
TEST_OBJS += $(TOML_TEST_OBJ)
SAN_OBJS += $(TOML_SAN_OBJ)
TSAN_OBJS += $(TOML_TSAN_OBJ)
TSAN_CLI_OBJS += $(TOML_TSAN_CLI_OBJ)
-include $(TOML_CLI_OBJ:.o=.d) $(TOML_TEST_OBJ:.o=.d) $(TOML_SAN_OBJ:.o=.d) $(TOML_TSAN_OBJ:.o=.d) $(TOML_TSAN_CLI_OBJ:.o=.d) $(TOML_FUZZ_OBJ:.o=.d)
build/femu_cli build/conformance/toml_raw_dump: $(TOML_CLI_OBJ)
build/femu_cli_tsan: $(TOML_TSAN_CLI_OBJ)
build/test_main build/test_main_iter: $(TOML_TEST_OBJ)
build/test_main_asan: $(TOML_SAN_OBJ)
build/test_main_tsan: $(TOML_TSAN_OBJ)
$(addprefix build/fuzz/replay_,$(FUZZ_TARGETS)): $(TOML_FUZZ_OBJ)
$(patsubst test/conformance/%.c,build/conformance/%,$(filter-out test/conformance/json_esf_driver.c test/conformance/toml_library_driver.c,$(wildcard test/conformance/*_driver.c))): $(TOML_CLI_OBJ)

build/conformance/toml_library_driver: $(OBJ_ROOT)/cli/test/conformance/toml_library_driver.o $(TOML_CLI_OBJ) $(patsubst %.c,$(OBJ_ROOT)/cli/%.o,$(BASE_SRCS) $(JSON_SRCS))
	@mkdir -p build/conformance
	$(CC) $(CFLAGS) $^ $(LDFLAGS) $(LDLIBS) -o $@

.PHONY: conformance-toml-library
conformance: conformance-toml-library
conformance-toml-library: build/conformance/toml_library_driver
	pict verification/pict/toml-library-diagnostics.pict /e:verification/pict/toml-library-diagnostics.seed.tsv > build/conformance/toml-library.tsv
	$(PICT_CHECK) verification/pict/toml-library-diagnostics.pict verification/pict/toml-library-diagnostics.seed.tsv build/conformance/toml-library.tsv
	diff -u verification/pict/toml-library-diagnostics.tsv build/conformance/toml-library.tsv
	$(WITH_ORACLE) python3 -B test/conformance/compare_toml_library.py

.PHONY: conformance-toml-spec
conformance-toml-spec: build/conformance/toml_library_driver
	python3 -B test/conformance/compare_toml_spec.py

# Use the shared proof runner with just the TOML registry entries.
.PHONY: verify-pal-toml
verify-pal-toml:
	@sed -n '1,/^# femu-registry-begin/p; /^verify_kernel .*toml/{s/femu_toml_digit_run$$/femu_toml_digit_run femu_toml_fraction_step/;p;}; /^# femu-registry-end/,$$p' scripts/verify-pal.sh | sh -c '. /dev/stdin' scripts/verify-pal.sh

.PHONY: check-toml-values
conformance: conformance-toml-spec
conformance-toml-library: check-toml-values
check-toml-values:
	@mkdir -p build/conformance
	pict verification/pict/toml-values.pict /e:verification/pict/toml-values.seed.tsv > build/conformance/toml-values.tsv
	$(PICT_CHECK) verification/pict/toml-values.pict verification/pict/toml-values.seed.tsv build/conformance/toml-values.tsv
	diff -u verification/pict/toml-values.tsv build/conformance/toml-values.tsv

.PHONY: conformance-cel-programs conformance-oracle-sources conformance-oracle-deps
conformance-oracle-sources:
	python3 -B test/conformance/check_oracle_sources.py

conformance-oracle-deps:
	python3 -B test/conformance/check_oracle_deps.py

build/conformance/cel_program_driver: test/conformance/cel_program_driver.c $(filter-out $(OBJ_ROOT)/cli/tools/%,$(CLI_OBJS))
	mkdir -p build/conformance
	$(CC) $(CFLAGS) $(CPPFLAGS) $^ $(LDFLAGS) $(LDLIBS) -o $@

conformance-cel-programs: build/conformance/cel_program_driver
	cd test/external/cel-spec && shasum -a 256 -c SHA256SUMS && python3 extract.py | cmp - selected.json
	cd verification/pict && $(PICT_CHECK) rules_layers.pict rules_layers.seed.tsv rules_layers.tsv
	$(WITH_DIFF_RELEASE) python3 test/conformance/compare_cel_programs.py $< @oracle@

conformance: conformance-oracle-sources conformance-oracle-deps conformance-cel-programs

.PHONY: conformance-proto-diag
PROTO_DIAG_PY = uv run --with protobuf==7.37.0 --with hpack==4.2.0 python -B test/conformance/proto_diag.py
PROTO_DIAG_ROOT = $(or $(FEMU_REFERENCE_REPO),../firebase-emulator)/crates/fireemu-proto-firestore/proto
build/fs.pb: $(wildcard $(PROTO_DIAG_ROOT)/google/*/*.proto $(PROTO_DIAG_ROOT)/google/firestore/*/*.proto $(PROTO_DIAG_ROOT)/google/firestore/admin/v1/*.proto)
	@mkdir -p build
	protoc -I$(PROTO_DIAG_ROOT) --include_imports --descriptor_set_out=$@ google/firestore/v1/firestore.proto google/firestore/admin/v1/firestore_admin.proto

build/proto_schema.inc: build/fs.pb test/conformance/proto_diag.py test/conformance/proto_string_fields.json
	$(PROTO_DIAG_PY) --schema >$@.tmp && mv $@.tmp $@

build/conformance/proto_diag: build/proto_schema.inc test/conformance/proto_diag_driver.c native/codec/femu_pb_diag.c native/codec/femu_pb_diag.h $(patsubst %.c,$(OBJ_ROOT)/cli/%.o,$(BASE_SRCS) native/codec/generated/FemuPbWire.c native/pubsub/femu_ps_pb_wire.c native/pubsub/femu_ps_error.c native/pubsub/generated/femu_ps_pb_schema.c native/pubsub/femu_ps_label.c native/pubsub/generated/femu_ps_label_table.c native/pubsub/generated/femu_ps_debug_table.c)
	@mkdir -p build/conformance
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG -Ibuild $(filter %.c %.o,$^) -o $@

conformance-proto-diag: build/conformance/proto_diag
	cmp build/proto_schema.inc native/codec/femu_pb_schema.inc
	pict verification/pict/proto_diag.pict /e:verification/pict/proto_diag.seed.tsv >build/proto_diag.tsv
	$(PICT_CHECK) verification/pict/proto_diag.pict verification/pict/proto_diag.seed.tsv build/proto_diag.tsv
	$(WITH_DIFF_RELEASE) $(PROTO_DIAG_PY) @oracle@

.PHONY: conformance-grpc-diag
build/conformance/grpc_diag_driver: test/conformance/grpc_diag_driver.c native/wire/femu_grpc_diag.c native/wire/femu_grpc_diag.h native/wire/femu_wire.c native/wire/generated/FemuWireSpec.c $(BASE_SRCS)
	@mkdir -p build/conformance
	$(CC) $(CPPFLAGS) $(CFLAGS) $(filter %.c,$^) $(LDFLAGS) $(LDLIBS) -o $@

conformance-grpc-diag: build/conformance/grpc_diag_driver
	python3 -B test/conformance/run_with_oracle.py --grpc build/grpc-oracle python3 -B test/conformance/grpc_diag.py @oracle@

# Aggregate conformance tiers and machine-generated conformance report.
# - `conformance`: fast standalone spec/library suites (plus diff-pipeline-double; no VM or full public-rest matrix).
# - `conformance-reference`: wire/protocol/daemon suites requiring FEMU_FIREEMU_REFERENCE (~1-2 min).
# - `conformance-slow`: heavy or VM-isolated suites separated from quick gates because conformance-h2spec
#   cross-builds Linux musl + runs h2spec inside a disposable sbx VM (~90 s, needs zig/go/sbx) and
#   diff-test-public-rest runs ~175 live daemon & Functions differential scripts (needs FEMU_REFERENCE_REPO).
# - `conformance-all`: umbrella target covering every conformance and differential tier.
# - `conformance-report`: checks test/conformance/report_manifest.json completeness against Makefile, runs
#   eligible targets, and writes build/conformance-report.{md,json}.
.PHONY: conformance-re2-exhaustive conformance-ws-autobahn
conformance-re2-exhaustive: build/conformance/re2_driver
	cd verification/pict && $(PICT_CHECK) re2_partial.pict re2_partial.seed.tsv re2_partial.tsv
	cd verification/pict && $(PICT_CHECK) re2_unicode.pict re2_unicode.seed.tsv re2_unicode.tsv
	$(WITH_ORACLE) python3 -B test/conformance/compare_re2.py --exhaustive all

conformance-ws-autobahn:
	sh scripts/conformance-ws-autobahn.sh

.PHONY: conformance-reference conformance-slow conformance-all conformance-report verify-all-conformance verify-all-full
conformance: diff-pipeline-double
conformance-reference: conformance-h2frames conformance-grpc conformance-grpc-java conformance-proto-grpc diff-pipeline-refusals diff-rtdb-0800 diff-google-json diff-test-firestore-pipeline diff-test-firestore-rest-h2c
conformance-slow: conformance-h2spec conformance-ws-autobahn conformance-re2-exhaustive diff-test-public-rest
.PHONY: conformance-reference conformance-slow conformance-all conformance-report conformance-sdk verify-all-conformance verify-all-full
conformance: diff-pipeline-double
.PHONY: conformance-storage-xml-mpu-sdk
conformance: conformance-storage-xml-mpu-sdk
conformance-storage-xml-mpu-sdk: build/femu_cli
	PYTHONDONTWRITEBYTECODE=1 uv run --no-project --no-build --python 3.12 test/sdk/storage_xml_mpu.py build/femu_cli

conformance-sdk: build/femu_cli
	@test -x "$(FEMU_FIREEMU_REFERENCE)" || { echo "Set FEMU_FIREEMU_REFERENCE to the Rust fireemu executable" >&2; exit 1; }
	@if [ -n "$(FEMU_REFERENCE_REPO)" ]; then sh scripts/check-reference-fresh.sh "$(FEMU_REFERENCE_REPO)" "$(FEMU_FIREEMU_REFERENCE)"; fi
	python3 -B test/conformance/sdk_interop.py build/femu_cli "$(FEMU_FIREEMU_REFERENCE)"
conformance-reference: conformance-h2frames conformance-grpc conformance-grpc-java conformance-sdk conformance-proto-grpc diff-pipeline-refusals diff-rtdb-0800 diff-google-json diff-test-firestore-pipeline diff-test-firestore-rest-h2c
conformance-slow: conformance-h2spec diff-test-public-rest
conformance-all: conformance conformance-reference conformance-slow

conformance-report:
	python3 -B scripts/conformance-report.py $(CONFORMANCE_REPORT_ARGS)

verify-all-conformance:
	sh scripts/verify-all.sh --conformance $(VERIFY_ARGS)

verify-all-full:
	sh scripts/verify-all.sh --all $(VERIFY_ARGS)

# Everything a merge into main needs, each check once: see scripts/verify-all.sh --milestone.
.PHONY: verify-milestone
verify-milestone:
	sh scripts/verify-all.sh --milestone $(VERIFY_ARGS)

# The protobuf and gRPC framing library comparisons need no Rust binary.
conformance: conformance-proto-diag conformance-grpc-diag

OWN_GRAMMAR_OBJS := $(addprefix $(OBJ_ROOT)/cli/test/conformance/own_,auth.o event.o rtdb.o)
-include $(OWN_GRAMMAR_OBJS:.o=.d)
build/conformance/own_grammars_driver: $(OWN_GRAMMAR_OBJS)
.PHONY: conformance-own-grammars
conformance: conformance-own-grammars
conformance-own-grammars: build/conformance/own_grammars_driver
	$(WITH_DIFF_DEBUG) python3 test/conformance/compare_own_grammars.py $< @oracle@

OWN_CBMC = PATH="/usr/bin:$$PATH" cbmc -DFEMU_SCALAR_SCANS $(CPPFLAGS) --bounds-check --pointer-check --signed-overflow-check --div-by-zero-check --unwinding-assertions --malloc-may-fail --malloc-fail-null
.PHONY: check-proved-c check-cbmc-sources check-regression-guards
check-regression-guards:
	python3 -B scripts/test-check-regression-guards.py -q
	python3 -B scripts/check-regression-guards.py

# A harness that lost a header, or a function it calls, would otherwise fail only when verify-cbmc reaches it.
check-cbmc-sources:
	python3 -B scripts/test-check-cbmc-sources.py
	python3 -B scripts/test-cbmc-cache-seed.py
	python3 -B scripts/check-cbmc-sources.py

# New C needs a PAL contract, or a reason in verification/unproved-c.tsv.
check-proved-c:
	python3 -B scripts/test-check-proved-c.py -q
	python3 -B scripts/test-verify-pal.py
	python3 -B scripts/test-pal-batch.py verification/pict/pal-batch.tsv
	python3 -B scripts/test-prove-kernel.py
	python3 -B scripts/check-proved-c.py
	python3 -B scripts/check-format-directives.py

.PHONY: verify-own-grammars
verify-own-grammars:
	$(OWN_CBMC) -DGSON_BYTES=6 verification/cbmc/verify_gson_reader.c --function proof_gson_begin --unwind 9 --unwindset strlen.0:80 --object-bits 12 --drop-unused-functions --slice-formula
	$(OWN_CBMC) verification/cbmc/verify_gson_reader.c --function proof_gson_step --unwind 7 --unwindset strlen.0:80 --object-bits 12 --drop-unused-functions --slice-formula
	$(OWN_CBMC) verification/cbmc/verify_gson_reader.c --function proof_gson_finish --unwind 7 --unwindset strlen.0:80 --object-bits 12 --drop-unused-functions --slice-formula
	$(OWN_CBMC) -DGSON_BYTES=12 verification/cbmc/verify_gson_reader.c --function proof_gson_character --unwind 14 --unwindset strlen.0:80 --object-bits 12 --drop-unused-functions --slice-formula
	$(OWN_CBMC) verification/cbmc/verify_gson_reader.c --function proof_gson_path --unwind 7 --unwindset strlen.0:80 --object-bits 12 --drop-unused-functions --slice-formula
	$(OWN_CBMC) verification/cbmc/verify_own_rtdb.c --function proof_own_rtdb --unwind 4 --unwindset strlen.0:10,__builtin___vsnprintf_chk.1:201 --slice-formula
	$(OWN_CBMC) verification/cbmc/own_event.c --unwind 5 --unwindset __builtin___strcpy_chk.0:32 --drop-unused-functions --object-bits 12 --slice-formula
	$(OWN_CBMC) verification/cbmc/own_event.c --function proof_eventarc_leaf --unwind 5 --unwindset __builtin___strcpy_chk.0:32,strchr.0:22 --drop-unused-functions --object-bits 12 --slice-formula
.PHONY: conformance-proto-priority conformance-proto-binary
conformance-reference: conformance-proto-priority
conformance-slow: conformance-proto-binary

conformance-proto-priority: build/femu_cli
	$(PICT_CHECK) verification/pict/proto_priority.pict verification/pict/proto_priority.seed.tsv verification/pict/proto_priority.tsv
	PYTHONDONTWRITEBYTECODE=1 uv run --with hpack==4.2.0 python test/conformance/proto_grpc_conformance.py --priority

conformance-proto-binary:
	$(PICT_CHECK) verification/pict/proto_binary.pict verification/pict/proto_binary.seed.tsv verification/pict/proto_binary.tsv
	bash test/external/protobuf/prepare.sh

.PHONY: conformance-unicode
conformance: conformance-unicode
conformance-unicode: build/conformance/unicode_driver build/conformance/query_driver
	python3 scripts/generate-unicode.py --check
	python3 -B test/conformance/compare_unicode.py

build/conformance/unicode_driver: test/conformance/unicode_driver.c native/base/femu_unicode.h native/base/femu_unicode_data.inc native/base/femu_unicode.c native/base/femu_unicode_props.c native/base/femu_unicode_props.inc native/base/femu_arena.c native/base/femu_slice.h
	@mkdir -p build/conformance
	$(CC) $(CFLAGS) $(CPPFLAGS) $< native/base/femu_arena.c native/base/femu_unicode.c native/base/femu_unicode_props.c $(LDFLAGS) -o $@

.PHONY: conformance-http-sig
conformance: conformance-http-sig
conformance-http-sig: build/conformance/http_sig_driver
	$(WITH_HTTP_SIG) python3 test/conformance/http_sig.py

build/conformance/http_sig_driver: test/conformance/http_sig_driver.c $(OBJ_ROOT)/cli/test/conformance/http_related.o native/hosting/femu_hosting.c native/hosting/femu_hosting_date.h $(filter-out $(OBJ_ROOT)/cli/tools/% $(OBJ_ROOT)/cli/native/hosting/femu_hosting.o $(OBJ_ROOT)/cli/native/services/femu_storage.o,$(CLI_OBJS))
	mkdir -p build/conformance
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(filter %.o,$^) $(LDFLAGS) $(LDLIBS) -o $@

.PHONY: verify-hosting-date
verify-hosting-date:
	mkdir -p build/conformance
	$(CC) -std=c11 -D_DARWIN_C_SOURCE -D_DEFAULT_SOURCE -D_XOPEN_SOURCE=700 -E -Inative/hosting verification/cbmc/verify_hosting_date.c > build/conformance/hosting_date.i
	cbmc build/conformance/hosting_date.i --function proof_hosting_date --bounds-check --pointer-check --signed-overflow-check --div-by-zero-check --unwinding-assertions --malloc-may-fail --malloc-fail-null --unwind 8
# Standalone provenance and library checks.
PROVENANCE_REPO = $(or $(FEMU_REFERENCE_REPO),$(HOME)/work/firebase-emulator)
.PHONY: conformance-managed conformance-seeded conformance-pretty conformance-character conformance-data conformance-schedule
conformance: conformance-pretty conformance-character conformance-managed conformance-seeded conformance-schedule
conformance-oracle-sources: conformance-data

build/conformance/managed-journal: tools/managed-journal/main.go tools/managed-journal/go.mod tools/managed-journal/go.sum
	@mkdir -p build/conformance
	cd tools/managed-journal && go build -mod=readonly -o ../../$@ .

conformance-managed: build/conformance/managed_driver build/conformance/managed-journal
	python3 test/conformance/compare_managed.py "$(PROVENANCE_REPO)"

conformance-seeded: build/conformance/seeded_driver
	$(WITH_ORACLE) python3 test/conformance/compare_seeded.py

build/conformance/seeded_driver: $(OBJ_ROOT)/cli/test/conformance/seeded_driver.o $(OBJ_ROOT)/cli/native/crypto/generated/FemuCrypto.o $(patsubst %.c,$(OBJ_ROOT)/cli/%.o,$(BASE_SRCS) $(JSON_SRCS))
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $^ $(LDFLAGS) $(LDLIBS) -o $@

conformance-data:
	python3 -B test/conformance/check_data_sources.py
	node ../conformance/src/hosting/generate-content-types.mjs --check

conformance-pretty: build/conformance/pretty_driver
	$(WITH_ORACLE) python3 -B test/conformance/compare_pretty.py

build/conformance/character_driver: $(OBJ_ROOT)/cli/test/conformance/character_driver.o $(filter-out %/femu_rtdb_rules_regex.o,$(CONFORMANCE_LIB_OBJS))
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $^ $(LDFLAGS) $(LDLIBS) -o $@

conformance-character: build/conformance/character_driver
	java test/conformance/CharacterCheck.java

conformance-schedule: build/femu_cli
	mkdir -p build/schedule
	cp "$(PROVENANCE_REPO)/crates/fireemu-core-functions/src/cron.rs" "$(PROVENANCE_REPO)/crates/fireemu-core-functions/src/env.rs" "$(PROVENANCE_REPO)/crates/fireemu-core-types/src/time.rs" tools/schedule/reference.rs build/schedule/
	rustc --edition 2024 build/schedule/reference.rs -o build/schedule-oracle
	cd tools/schedule && go build -mod=readonly -o ../../build/cron-oracle .
	python3 test/conformance/compare_schedule.py build/femu_cli "$(abspath ..)"
QUERY_OBJS := $(filter-out %/femu_fs_pipeline.o %/femu_remote_config_http.o,$(patsubst %.c,$(OBJ_ROOT)/cli/%.o,$(LIB_SRCS)))
build/conformance/query_driver: test/conformance/query_driver.c native/base/femu_unicode.h native/base/femu_unicode_data.inc native/services/femu_fs_pipeline.c native/services/femu_remote_config_http.c $(QUERY_OBJS)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(QUERY_OBJS) $(LDFLAGS) $(LDLIBS) -o $@

.PHONY: diff-query-fuzz
conformance: diff-query-fuzz
diff-test: $(if $(FEMU_REPORT_TARGET),,diff-query-fuzz)
QUERY_ORACLE_DIR ?= $(or $(CARGO_TARGET_DIR),tools/diff-oracle/target)
diff-query-fuzz: build/femu_cli build/conformance/query_driver build/conformance/misc_driver
	$(WITH_DIFF_DEBUG) python3 -B test/conformance/compare_query.py @oracle@ $(QUERY_FUZZ_INPUT)

.PHONY: diff-query-transform
conformance-reference: diff-query-transform
diff-test: $(if $(FEMU_FIREEMU_REFERENCE),diff-query-transform)
diff-query-transform: build/femu_cli
	@test -x "$(FEMU_FIREEMU_REFERENCE)" || { echo "Set FEMU_FIREEMU_REFERENCE to the Rust fireemu executable" >&2; exit 1; }
	python3 -B test/differential/firestore_enterprise_pipeline.py build/femu_cli "$(FEMU_FIREEMU_REFERENCE)" --transform-only

# RFC 9112 message framing and refusals: the product parser against hyper 1.11.0, httparse, llhttp 9.3.0 and an
# RFC 9112 model, over the llhttp request corpus, PICT and named framing cases, and seeded mutations.
.PHONY: conformance-http1-framing
conformance: conformance-http1-framing
conformance-http1-framing: build/conformance/http1_framing_driver
	$(PICT_CHECK) verification/pict/http1-framing.pict verification/pict/http1-framing.seed.tsv verification/pict/http1-framing.tsv
	$(WITH_HTTP_SIG) python3 -B test/conformance/http1_framing.py

build/conformance/http1_framing_driver: test/conformance/http1_framing_driver.c $(filter-out $(OBJ_ROOT)/cli/tools/%,$(CLI_OBJS))
	mkdir -p build/conformance
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(filter %.o,$^) $(LDFLAGS) $(LDLIBS) -o $@
# Bounded CBMC proofs for the RFC 9112 framing helpers of native/wire/femu_wire.c.
HTTP1_FRAMING_PROOFS = proof_content_length:7 proof_content_length_limit:27 proof_transfer_codings:11 proof_transfer_codings_quoted:8 proof_transfer_codings_quoted_comma:17 proof_unsupported_coding:2 proof_transfer_parameters:8 proof_quoted_string:8 proof_chunk_ext:8 proof_absolute_form:16
# proof_transfer_codings checks the list splitting over bytes without DQUOTE or `;`, so the nested quoted-string and
# parameter loops run at most once there (their own proofs cover them); unwinding them fully inside the list loop ran for hours.
# It also checks the exact element count and whether the last element is chunked against a byte-by-byte DFA of the list
# rule; that roughly doubled its time (about 6.5 to 15 minutes on a loaded M-series machine).
HTTP1_FRAMING_STUBS = --unwindset http1_quoted_string_end.0:1,http1_parameters_valid.0:2
.PHONY: verify-http1-framing list-http1-framing prepare-http1-framing
verify-http1-framing: prepare-http1-framing
prepare-http1-framing:
	sh scripts/verify-cbmc.sh --check-registry
	mkdir -p build/conformance
	$(CC) -std=c11 -D_DARWIN_C_SOURCE -D_DEFAULT_SOURCE -D_XOPEN_SOURCE=700 -E -Inative/runtime -Inative/base -Inative/codec -Inative/codec/generated -Inative/json -Inative/json/generated -Inative/wire -Inative/wire/generated -Inative/io verification/cbmc/verify_http1_framing.c > build/conformance/http1_framing.i
verify-http1-framing list-http1-framing:
	@set -e; for proof in $(HTTP1_FRAMING_PROOFS); do \
	  extra=; case $${proof%%:*} in proof_transfer_codings) extra="$(HTTP1_FRAMING_STUBS)";; proof_transfer_codings_quoted_comma) extra="--object-bits 12 --drop-unused-functions --slice-formula --unwindset http1_skip_ows.0:2,http1_token_end.0:9,http1_quoted_string_end.0:4,http1_parameters_valid.0:3,wire_ows_trim_end.0:2,http1_transfer_codings.1:3";; esac; \
	  set -- "$${proof%%:*}" --unsigned-overflow-check --unwind "$${proof##*:}" $$extra; \
	  if [ "$@" = list-http1-framing ]; then echo "$$*"; continue; fi; \
	  cbmc build/conformance/http1_framing.i --function "$$@" --bounds-check --pointer-check --signed-overflow-check --div-by-zero-check --unwinding-assertions --malloc-may-fail --malloc-fail-null >build/conformance/http1_framing_$${proof%%:*}.log 2>&1 || { tail -40 build/conformance/http1_framing_$${proof%%:*}.log; exit 1; }; \
	  echo "$${proof%%:*}: $$(tail -1 build/conformance/http1_framing_$${proof%%:*}.log)"; \
	done

# PGS only replaces the arena object. Only the comparison needs the port lock.
PGS_ROOT ?= $(HOME)/work/proof-guided-sanitizer
PGS_OBJS = $(subst $(SAN_OBJ_ROOT)/native/base/femu_arena.o,build/femu_arena_pgs.o,$(SAN_OBJS))

.PHONY: test-pgs pgs-build
test-pgs:
	@PGS_ROOT="$(PGS_ROOT)" sh scripts/run-pgs.sh build $(JOBS)

build/pgs/test_main_asan: $(SAN_OBJS)
	@$(SAN_CC) $(SAN_CFLAGS) $(SAN_OBJS) $(LDFLAGS) $(LDLIBS) $(SAN_LDLIBS) -o $@

pgs-build: build/pgs/test_main_asan
	@PGS_ROOT="$(PGS_ROOT)" sh scripts/run-pgs.sh compile $(SAN_CFLAGS) -DFEMU_TEST_ALLOC_COUNTERS=1 $(CPPFLAGS)
	@$(SAN_CC) $(SAN_CFLAGS) $(PGS_OBJS) "$(PGS_ROOT)/build/libpgs_rt.a" $(LDFLAGS) $(LDLIBS) $(SAN_LDLIBS) -o build/test_main_pgs
	@sh scripts/with-port-lock.sh sh scripts/run-pgs.sh compare

endif # port-intensive goals

.PHONY: verify-linux-gcc
verify-linux-gcc:
	sh scripts/verify-linux-gcc.sh
