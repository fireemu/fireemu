#!/bin/sh
# The whole conformance report in two lanes: the targets that open no port run beside the ones that do. Both lanes run
# each target once, and the last step builds the report from their logs, which it accepts only for this commit, this
# worktree content and this reference. Run it under scripts/with-port-lock.sh.
set -eu
cd "$(dirname "$0")/.."
if [ "${FEMU_PORT_LOCK_HELD:-}" != 1 ]; then
  echo "run-full-report: run this under scripts/with-port-lock.sh" >&2
  exit 1
fi
# Some targets start the servers with an empty HOME, where Volta's node shim never answers: put the real node first.
if command -v node >/dev/null 2>&1; then
  node_dir=$(dirname "$(node -p process.execPath)")
  PATH=$node_dir:$PATH
  export PATH
fi
# Library and specification comparisons over pipes. Everything else stays in the port lane.
# When FEMU_ORACLE_SOURCES is unset, omit targets whose manifest entry requires it so
# `verify-all.sh --milestone` can run with FEMU_BASELINE_CLI alone.
quiet="conformance-re2-exhaustive,conformance-re2,conformance-hpack,conformance-http-sig,conformance-seeded,conformance-proto-binary"
quiet="$quiet,diff-query-fuzz,conformance-toml,conformance-utf8,conformance-crypto,conformance-ws,conformance-json-esf"
eval "$(python3 -B - "$quiet" "${FEMU_ORACLE_SOURCES:-}" <<'PY'
import json, shlex, sys
quiet_set = set(sys.argv[1].split(","))
have_oracle = bool(sys.argv[2])
targets = json.load(open("test/conformance/report_manifest.json"))["targets"]
names = [t["target"] for t in targets]
if quiet_set - set(names):
    sys.exit(f"run-full-report: unknown targets {sorted(quiet_set - set(names))}")
skipped = []
quiet_out = []
ports_out = []
for t in targets:
    name = t["target"]
    if not have_oracle and "FEMU_ORACLE_SOURCES" in (t.get("requires") or []):
        skipped.append(name)
        continue
    if name in quiet_set:
        quiet_out.append(name)
    else:
        ports_out.append(name)
if skipped:
    sys.stderr.write(f"run-full-report: omitting {len(skipped)} FEMU_ORACLE_SOURCES targets (unset): {', '.join(skipped)}\n")
print("quiet=" + shlex.quote(",".join(quiet_out)))
print("ports=" + shlex.quote(",".join(ports_out)))
PY
)"
# The port lane needs only these, so the two lanes never compile into the same object directory at once.
make -j8 build/femu_cli build/pipeline-double
report() { python3 -B scripts/conformance-report.py "$@"; }
report --targets "$quiet" --json-out build/report-quiet.json --md-out build/report-quiet.md &
quiet_pid=$!
trap 'kill "$quiet_pid" 2>/dev/null || true' EXIT INT TERM
failed=0
report --include-slow --targets "$ports" --json-out build/report-ports.json --md-out build/report-ports.md || failed=1
wait "$quiet_pid" || failed=1
trap - EXIT INT TERM
report --include-slow --from-logs || failed=1
exit "$failed"
