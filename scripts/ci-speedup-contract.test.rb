#!/usr/bin/env ruby
# frozen_string_literal: true

require "minitest/autorun"
require "open3"
require "tmpdir"
require "yaml"
require_relative "ci-speedup-contract"

class CiSpeedupContractTest < Minitest::Test
  ROOT = CiSpeedupContract::ROOT
  TABLE = File.readlines(File.join(__dir__, "ci-speedup-contract.pict.tsv"), chomp: true).map { |line| line.split("\t") }
  HEADER = TABLE.first.freeze
  ROWS = TABLE.drop(1).map { |cells| HEADER.zip(cells).to_h }.freeze

  def load_real
    [
      CiSpeedupContract.load_yaml(File.join(ROOT, ".github", "workflows", "release.yml")),
      CiSpeedupContract.load_yaml(File.join(ROOT, ".github", "workflows", "ci.yml")),
      CiSpeedupContract.load_yaml(File.join(ROOT, ".github", "workflows", "formal-verification.yml")),
      CiSpeedupContract.load_yaml(File.join(ROOT, ".github", "workflows", "kani.yml"))
    ]
  end

  def apply_row(release_doc, ci_doc, formal_doc, row)
    case row.fetch("ReleaseDag")
    when "valid" then nil
    when "missing_linux_job"
      release_doc["jobs"].delete("build-linux-x64")
    when "downstream_waits_all_build"
      release_doc["jobs"]["strict-production"]["needs"] = %w[plan build]
    when "publish_skips_linux_job"
      release_doc["jobs"]["publish"]["needs"] = %w[plan build test verify-artifact reproducible strict-production]
    when "publish_missing_input_check"
      release_doc["jobs"]["publish"]["steps"].reject! { |s| s["run"].to_s.include?("verify-publish-inputs.mjs") }
    when "reproducible_not_bound"
      release_doc["jobs"]["reproducible"]["steps"].reject! { |s| s.dig("with", "name") == "package-linux-x64" }
    when "reproducible_weak_hash"
      cmp = release_doc["jobs"]["reproducible"]["steps"].find { |s| s["name"] == "the two builds are byte-identical" }
      cmp["run"] = "first=$(awk '{print $1}' first.sha256); second=$(cat second.sha256)\ntest \"$first\" = \"$second\"\n" if cmp
    else
      flunk "unknown ReleaseDag factor: #{row['ReleaseDag']}"
    end

    case row.fetch("ReleaseTest")
    when "two_shards" then nil
    when "unsharded"
      release_doc["jobs"]["test"].delete("strategy")
    when "missing_leak_fixture"
      release_doc["jobs"]["test"]["steps"].reject! { |s| s["run"].to_s.include?("leak_fixture --profile pr") }
    when "fail_fast_true"
      release_doc["jobs"]["test"]["strategy"]["fail-fast"] = true
    else
      flunk "unknown ReleaseTest factor: #{row['ReleaseTest']}"
    end

    case row.fetch("CiTest")
    when "two_shards" then nil
    when "unsharded"
      ci_doc["jobs"]["test"].delete("strategy")
    when "missing_single_gates"
      ci_doc["jobs"]["test"]["steps"].reject! { |s| s["run"].to_s.include?("traceability-check") }
    when "fail_fast_true"
      ci_doc["jobs"]["test"]["strategy"]["fail-fast"] = true
    else
      flunk "unknown CiTest factor: #{row['CiTest']}"
    end

    case row.fetch("SmokeCache")
    when "shared_readonly" then nil
    when "writable_mode"
      ci_doc["jobs"]["sdk-smoke-python"]["cache-mode"] = "write"
    when "saves_cache"
      cache = ci_doc["jobs"]["sdk-smoke-go"]["steps"].find { |s| s["uses"].to_s.start_with?("Swatinem/rust-cache@") }
      cache["with"]["save-if"] = "true"
    when "isolated_unwritten_key"
      cache = ci_doc["jobs"]["functions-python"]["steps"].find { |s| s["uses"].to_s.start_with?("Swatinem/rust-cache@") }
      cache["with"].delete("shared-key")
      cache["with"]["key"] = "functions-python"
    else
      flunk "unknown SmokeCache factor: #{row['SmokeCache']}"
    end

    case row.fetch("FormalDedup")
    when "single_push_coverage" then nil
    when "push_runs_kani_twice"
      formal_doc["jobs"]["kani"].delete("if")
    when "push_runs_loom_twice"
      ci_doc["jobs"]["verify"]["steps"].each { |s| s.delete("if") if s["if"] == "github.event_name != 'push'" }
    when "site_push_skips_loom"
      formal_doc["jobs"]["loom"]["if"] = "github.event_name == 'workflow_dispatch'"
    when "push_skips_quint"
      formal_doc["jobs"]["quint"]["if"] = "github.event_name == 'workflow_dispatch'"
    else
      flunk "unknown FormalDedup factor: #{row['FormalDedup']}"
    end
  end

  def valid_row?(row)
    row["ReleaseDag"] == "valid" &&
      row["ReleaseTest"] == "two_shards" &&
      row["CiTest"] == "two_shards" &&
      row["SmokeCache"] == "shared_readonly" &&
      row["FormalDedup"] == "single_push_coverage"
  end

  def test_checked_in_workflows_satisfy_the_contract
    assert_empty CiSpeedupContract.validate_files
  end

  def test_pict_table_holds_all_factors_and_required_seeds
    assert_equal %w[ReleaseDag ReleaseTest CiTest SmokeCache FormalDedup], HEADER
    assert_operator ROWS.length, :>=, 35
    seeds = File.readlines(File.join(__dir__, "ci-speedup-contract.seed.tsv"), chomp: true).drop(1)
    raw_rows = TABLE.drop(1).map { |r| r.join("\t") }
    seeds.each { |seed| assert_includes raw_rows, seed }
  end

  def test_every_pict_row_is_accepted_or_rejected_as_specified
    ROWS.each_with_index do |row, index|
      release_doc, ci_doc, formal_doc, kani_doc = load_real
      apply_row(release_doc, ci_doc, formal_doc, row)
      errors = CiSpeedupContract.validate(release_doc: release_doc, ci_doc: ci_doc, formal_doc: formal_doc, kani_doc: kani_doc)
      if valid_row?(row)
        assert_empty errors, "row #{index + 1} should pass: #{row.inspect}, got #{errors.inspect}"
      else
        refute_empty errors, "row #{index + 1} should fail: #{row.inspect}"
      end
    end
  end

  def test_main_push_runs_loom_and_kani_exactly_once_for_code_and_site_only_paths
    _release_doc, ci_doc, formal_doc, kani_doc = load_real
    %w[
      crates/fireemu/src/lib.rs
      site/astro.config.mjs
      site/src/pages/index.astro
      site/src/content/docs/index.mdx
    ].each do |changed_path|
      assert_equal 1, CiSpeedupContract.loom_runs_for_main_push(ci_doc, formal_doc, changed_path), "Loom count for #{changed_path}"
      assert_equal 1, CiSpeedupContract.kani_runs_for_main_push(kani_doc, formal_doc, changed_path), "Kani count for #{changed_path}"
    end
  end

  # Exercises the actual shell scripts from release.yml's reproducible job under plain `bash -e`
  # (without relying on implicit runner pipefail) across valid, packaged-missing, rebuild-missing,
  # both-missing, and byte-mismatch cases.
  def test_reproducible_shell_steps_reject_packaged_rebuild_and_dual_hash_failures
    release_doc, = load_real
    steps = release_doc.dig("jobs", "reproducible", "steps")
    first_script = steps.find { |s| s["name"] == "digest of the packaged linux-x64 binary" }.fetch("run")
    second_script = steps.find { |s| s["name"] == "second build, from a copy under another path" }.fetch("run")
    compare_script = steps.find { |s| s["name"] == "the two builds are byte-identical" }.fetch("run")

    run_bash = lambda do |script, dir, env = {}|
      # Rewrite `/tmp/fireemu-rebuild` to a scratch subdir so tests stay isolated and clean.
      isolated = script.gsub("/tmp/fireemu-rebuild", File.join(dir, "rebuild-copy"))
      # Ensure Linux `sha256sum` exists on macOS test hosts by providing a tiny shim when absent.
      shim_dir = File.join(dir, "bin-shim")
      Dir.mkdir(shim_dir) unless Dir.exist?(shim_dir)
      unless system("command -v sha256sum >/dev/null 2>&1")
        shim = File.join(shim_dir, "sha256sum")
        File.write(shim, "#!/bin/sh\nexec shasum -a 256 \"$@\"\n")
        File.chmod(0o755, shim)
      end
      cargo_shim = File.join(shim_dir, "cargo")
      File.write(cargo_shim, "#!/bin/sh\nset -e\nif [ -n \"$FAKE_REBUILD_BYTES\" ]; then\n  mkdir -p target/x86_64-unknown-linux-musl/release\n  printf '%s' \"$FAKE_REBUILD_BYTES\" > target/x86_64-unknown-linux-musl/release/fireemu\nfi\n")
      File.chmod(0o755, cargo_shim)

      full_env = {
        "PATH" => "#{shim_dir}:#{ENV.fetch('PATH')}",
        "GITHUB_WORKSPACE" => ws = File.join(dir, "ws")
      }.merge(env)
      _out, _err, status = Open3.capture3(full_env, "bash", "-e", "-c", isolated, chdir: ws)
      status.success?
    end

    # 1. Identical non-empty binaries pass all 3 steps.
    Dir.mktmpdir("repro-ok") do |dir|
      ws = File.join(dir, "ws")
      FileUtils.mkdir_p(File.join(ws, "npm/platforms/build/linux-x64/bin"))
      File.write(File.join(ws, "npm/platforms/build/linux-x64/bin/fireemu"), "release-bytes-v1")
      assert run_bash.call(first_script, dir)
      assert run_bash.call(second_script, dir, "FAKE_REBUILD_BYTES" => "release-bytes-v1")
      assert run_bash.call(compare_script, dir)
    end

    # 2. Packaged binary missing: step 1 fails, AND compare_script also rejects empty first.sha256.
    Dir.mktmpdir("repro-missing-first") do |dir|
      ws = File.join(dir, "ws")
      FileUtils.mkdir_p(ws)
      refute run_bash.call(first_script, dir), "packaged digest step must fail when binary is missing"
      File.write(File.join(ws, "first.sha256"), "")
      assert run_bash.call(second_script, dir, "FAKE_REBUILD_BYTES" => "release-bytes-v1")
      refute run_bash.call(compare_script, dir), "compare step must fail when first.sha256 is empty"
    end

    # 3. Rebuilt binary missing: step 2 fails, AND compare_script also rejects empty second.sha256.
    Dir.mktmpdir("repro-missing-second") do |dir|
      ws = File.join(dir, "ws")
      FileUtils.mkdir_p(File.join(ws, "npm/platforms/build/linux-x64/bin"))
      File.write(File.join(ws, "npm/platforms/build/linux-x64/bin/fireemu"), "release-bytes-v1")
      assert run_bash.call(first_script, dir)
      refute run_bash.call(second_script, dir), "rebuild digest step must fail when rebuilt binary is missing"
      File.write(File.join(ws, "second.sha256"), "")
      refute run_bash.call(compare_script, dir), "compare step must fail when second.sha256 is empty"
    end

    # 4. Both hashes empty (Sol's Should Fix scenario): compare_script MUST refuse `"" = ""`.
    Dir.mktmpdir("repro-both-empty") do |dir|
      ws = File.join(dir, "ws")
      FileUtils.mkdir_p(ws)
      File.write(File.join(ws, "first.sha256"), "")
      File.write(File.join(ws, "second.sha256"), "")
      refute run_bash.call(compare_script, dir), "compare step must refuse matching empty digests"
    end

    # 5. Mismatched non-empty binaries: compare_script fails.
    Dir.mktmpdir("repro-mismatch") do |dir|
      ws = File.join(dir, "ws")
      FileUtils.mkdir_p(File.join(ws, "npm/platforms/build/linux-x64/bin"))
      File.write(File.join(ws, "npm/platforms/build/linux-x64/bin/fireemu"), "release-bytes-v1")
      assert run_bash.call(first_script, dir)
      assert run_bash.call(second_script, dir, "FAKE_REBUILD_BYTES" => "different-bytes-v2")
      refute run_bash.call(compare_script, dir), "compare step must fail when digests differ"
    end
  end

  def assert_single_violation_refused(label)
    release_doc, ci_doc, formal_doc, kani_doc = load_real
    yield release_doc, ci_doc, formal_doc, kani_doc
    errors = CiSpeedupContract.validate(release_doc: release_doc, ci_doc: ci_doc, formal_doc: formal_doc, kani_doc: kani_doc)
    refute_empty errors, "expected contract to refuse #{label}"
  end

  def test_each_individual_guard_rejects_its_own_violation
    assert_single_violation_refused("wrong linux runner") do |rel, _, _, _|
      rel["jobs"]["build-linux-x64"]["runs-on"] = "macos-latest"
    end
    assert_single_violation_refused("missing ui dependency on build-linux-x64") do |rel, _, _, _|
      rel["jobs"]["build-linux-x64"]["needs"] = ["plan"]
    end
    assert_single_violation_refused("missing archive upload on build-linux-x64") do |rel, _, _, _|
      rel["jobs"]["build-linux-x64"]["steps"].reject! { |s| s.dig("with", "name") == "archive-linux-x64" }
    end
    assert_single_violation_refused("plan not excluding linux-x64") do |rel, _, _, _|
      rel["jobs"]["plan"]["steps"].find { |s| s["id"] == "matrix" }["run"] = 'echo "other_platforms=$(node npm/scripts/matrix.mjs)" >> "$GITHUB_OUTPUT"'
    end
    assert_single_violation_refused("verify-artifact waiting on full build") do |rel, _, _, _|
      rel["jobs"]["verify-artifact"]["needs"] = %w[plan build]
    end
    assert_single_violation_refused("reproducible missing package download") do |rel, _, _, _|
      rel["jobs"]["reproducible"]["steps"].reject! { |s| s.dig("with", "name") == "package-linux-x64" }
    end
    assert_single_violation_refused("reproducible first step missing pipefail") do |rel, _, _, _|
      step = rel["jobs"]["reproducible"]["steps"].find { |s| s["name"] == "digest of the packaged linux-x64 binary" }
      step["run"] = "sha256sum npm/platforms/build/linux-x64/bin/fireemu | tee first.sha256"
    end
    assert_single_violation_refused("reproducible second step missing pipefail") do |rel, _, _, _|
      step = rel["jobs"]["reproducible"]["steps"].find { |s| s["name"] == "second build, from a copy under another path" }
      step["run"] = step["run"].sub("set -euo pipefail\n", "")
    end
    assert_single_violation_refused("reproducible compare step missing 64-hex check") do |rel, _, _, _|
      step = rel["jobs"]["reproducible"]["steps"].find { |s| s["name"] == "the two builds are byte-identical" }
      step["run"] = "set -euo pipefail\nfirst=$(awk '{print $1}' first.sha256); second=$(cat second.sha256)\ntest \"$first\" = \"$second\"\n"
    end
    assert_single_violation_refused("publish verify-publish-inputs placed after checksums") do |rel, _, _, _|
      steps = rel["jobs"]["publish"]["steps"]
      v = steps.delete(steps.find { |s| s["run"].to_s.include?("verify-publish-inputs.mjs") })
      idx = steps.index { |s| s["name"] == "publish the platform packages" }
      steps.insert(idx, v)
    end
    assert_single_violation_refused("ci package missing verify-publish-inputs test") do |_, ci, _, _|
      ci["jobs"]["package"]["steps"].reject! { |s| s["run"].to_s.include?("verify-publish-inputs.test.mjs") }
    end
    assert_single_violation_refused("release test fail-fast enabled") do |rel, _, _, _|
      rel["jobs"]["test"]["strategy"]["fail-fast"] = true
    end
    assert_single_violation_refused("release test wrong shards") do |rel, _, _, _|
      rel["jobs"]["test"]["strategy"]["matrix"]["shard"] = ["1/1"]
    end
    assert_single_violation_refused("release leak_fixture continue-on-error") do |rel, _, _, _|
      rel["jobs"]["test"]["steps"].find { |s| s["run"].to_s.include?("leak_fixture --profile pr") }["continue-on-error"] = true
    end
    assert_single_violation_refused("ci test fail-fast enabled") do |_, ci, _, _|
      ci["jobs"]["test"]["strategy"]["fail-fast"] = true
    end
    assert_single_violation_refused("ci test wrong shards") do |_, ci, _, _|
      ci["jobs"]["test"]["strategy"]["matrix"]["shard"] = ["1/1"]
    end
    assert_single_violation_refused("ci test bad job name prefix") do |_, ci, _, _|
      ci["jobs"]["test"]["name"] = "linux-shard-${{ matrix.shard }}"
    end
    assert_single_violation_refused("ci test single gate continue-on-error") do |_, ci, _, _|
      ci["jobs"]["test"]["steps"].find { |s| s["run"].to_s.include?("compat-check") }["continue-on-error"] = true
    end
    assert_single_violation_refused("smoke job saves cache") do |_, ci, _, _|
      cache = ci["jobs"]["sdk-smoke-go"]["steps"].find { |s| s["uses"].to_s.start_with?("Swatinem/rust-cache@") }
      cache["with"]["save-if"] = "true"
    end
    assert_single_violation_refused("smoke job adds isolated cache key") do |_, ci, _, _|
      cache = ci["jobs"]["functions-python"]["steps"].find { |s| s["uses"].to_s.start_with?("Swatinem/rust-cache@") }
      cache["with"]["key"] = "functions-python"
    end
    assert_single_violation_refused("formal kani runs on push") do |_, _, formal, _|
      formal["jobs"]["kani"].delete("if")
    end
    assert_single_violation_refused("formal kani disabled on workflow_dispatch") do |_, _, formal, _|
      formal["jobs"]["kani"]["if"] = "false"
    end
    assert_single_violation_refused("formal paths-ignore skips site pushes") do |_, _, formal, _|
      formal_on = formal["on"] || formal[true]
      formal_on["push"]["paths-ignore"] = ["site/**"]
    end
    assert_single_violation_refused("formal loom skips push") do |_, _, formal, _|
      formal["jobs"]["loom"]["if"] = "github.event_name == 'workflow_dispatch'"
    end
    assert_single_violation_refused("formal loom does not save pr-loom on main") do |_, _, formal, _|
      cache = formal["jobs"]["loom"]["steps"].find { |s| s["uses"].to_s.start_with?("Swatinem/rust-cache@") }
      cache["with"]["save-if"] = "false"
    end
    assert_single_violation_refused("ci verify loom runs on push too") do |_, ci, _, _|
      ci["jobs"]["verify"]["steps"].find { |s| s["run"].to_s.include?("fireemu-verification-loom") }.delete("if")
    end
    assert_single_violation_refused("ci verify loom skipped on pull_request") do |_, ci, _, _|
      ci["jobs"]["verify"]["steps"].find { |s| s["run"].to_s.include?("fireemu-verification-loom") }["if"] = "false"
    end
    assert_single_violation_refused("kani.yml filters out site pushes") do |_, _, _, kani|
      kani_on = kani["on"] || kani[true]
      kani_on["push"]["paths-ignore"] = ["site/**"]
    end
    assert_single_violation_refused("formal lean keeps 4 shards") do |_, _, formal, _|
      formal["jobs"]["lean"]["strategy"]["matrix"]["shard"] = [1, 2, 3, 4]
    end
  end
end
