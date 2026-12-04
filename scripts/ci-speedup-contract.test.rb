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
      cmp["run"] = "set -euo pipefail\nfirst=$(awk '{print $1}' first.sha256); second=$(cat second.sha256)\nprintf '%s\\n' \"$first\" | grep -Eq '^[0-9a-f]{64}$'\nprintf '%s\\n' \"$second\" | grep -Eq '^[0-9a-f]{64}$'\ntest \"$first\" = \"$second\"\n" if cmp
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
    when "consecutive_push_cancels_loom"
      formal_doc["concurrency"] = { "group" => "${{ github.workflow }}-${{ github.ref }}", "cancel-in-progress" => true }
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
    assert_operator ROWS.length, :>=, 40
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

  def test_consecutive_code_and_site_pushes_plus_manual_dispatch_each_complete_loom_once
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

    counts = CiSpeedupContract.completed_loom_runs_for_overlapping_events(
      ci_doc,
      formal_doc,
      CiSpeedupContract::OVERLAPPING_MAIN_EVENTS
    )
    assert_equal [1, 1, 1, 1, 1], counts
  end

  def test_release_plan_normalizes_both_plain_and_v_prefixed_manual_versions
    release_doc, = load_real
    version_script = release_doc.dig("jobs", "plan", "steps").find { |s| s["id"] == "version" }.fetch("run")

    Dir.mktmpdir("plan-version") do |dir|
      ["1.2.3", "v1.2.3"].each do |raw_input|
        out_file = File.join(dir, "gh-out-#{raw_input.tr('.', '_')}")
        File.write(out_file, "")
        env = {
          "EVENT" => "workflow_dispatch",
          "INPUT_VERSION" => raw_input,
          "GITHUB_OUTPUT" => out_file
        }
        _out, err, status = Open3.capture3(env, "bash", "-e", "-c", version_script, chdir: ROOT)
        assert status.success?, "plan version script failed for #{raw_input}: #{err}"
        outputs = File.readlines(out_file, chomp: true).map { |l| l.split("=", 2) }.to_h
        assert_equal "1.2.3", outputs["version"], "normalized version for #{raw_input}"
        assert_equal "false", outputs["publish"]
      end
    end
  end

  def test_publish_layout_step_restores_executable_mode_stripped_by_download_artifact
    release_doc, = load_real
    layout_script = release_doc.dig("jobs", "publish", "steps")
                               .find { |s| s["name"] == "the download layout is what the scripts expect" }
                               .fetch("run")

    Dir.mktmpdir("publish-layout") do |dir|
      # Build all 5 real platform packages + archives, then wrap packages in `package-<name>` with 0644 modes
      # exactly as `actions/download-artifact@v8.0.2` produces them.
      build_helper = <<~JS
        import { chmodSync, mkdirSync, renameSync, writeFileSync } from "node:fs";
        import { execFileSync } from "node:child_process";
        import { join } from "node:path";
        import { PLATFORMS } from "./npm/platforms/platforms.mjs";
        import { buildPlatformPackage } from "./npm/platforms/build-platform.mjs";

        const root = process.argv[1];
        const buildDir = join(root, "npm", "platforms", "build");
        const distDir = join(root, "dist");
        const rawDir = join(root, "raw");
        mkdirSync(buildDir, { recursive: true });
        mkdirSync(distDir, { recursive: true });
        mkdirSync(rawDir, { recursive: true });

        for (const p of PLATFORMS) {
          const rawBin = join(rawDir, `bin-${p.name}${p.exe}`);
          writeFileSync(rawBin, `daemon-${p.name}`);
          const outDir = join(buildDir, p.name);
          buildPlatformPackage({ platformName: p.name, binaryPath: rawBin, outDir, version: "1.2.3" });
          if (p.os === "win32") {
            execFileSync("zip", ["-qr", join(distDir, `fireemu-1.2.3-${p.name}.zip`), p.name], { cwd: buildDir });
          } else {
            execFileSync("tar", ["-czf", join(distDir, `fireemu-1.2.3-${p.name}.tar.gz`), "-C", buildDir, p.name], {
              env: { ...process.env, COPYFILE_DISABLE: "1" },
            });
          }
          // Simulate actions/download-artifact: nested under package-<name> with 0644 on binary.
          chmodSync(join(outDir, "bin", `fireemu${p.exe}`), 0o644);
          renameSync(outDir, join(buildDir, `package-${p.name}`));
        }
      JS
      _o, e, s = Open3.capture3("node", "--input-type=module", "-e", build_helper, dir, chdir: ROOT)
      assert s.success?, "fixture setup failed: #{e}"

      _o2, e2, s2 = Open3.capture3("bash", "-e", "-c", layout_script, chdir: dir)
      assert s2.success?, "publish layout script failed: #{e2}"

      _o3, e3, s3 = Open3.capture3("node", File.join(ROOT, "npm/scripts/verify-publish-inputs.mjs"), "1.2.3", chdir: dir)
      assert s3.success?, "verify-publish-inputs failed after layout chmod restoration: #{e3}"
    end
  end

  def test_reproducible_shell_steps_reject_multiline_short_long_empty_missing_and_mismatched_hashes
    release_doc, = load_real
    steps = release_doc.dig("jobs", "reproducible", "steps")
    first_script = steps.find { |s| s["name"] == "digest of the packaged linux-x64 binary" }.fetch("run")
    second_script = steps.find { |s| s["name"] == "second build, from a copy under another path" }.fetch("run")
    compare_script = steps.find { |s| s["name"] == "the two builds are byte-identical" }.fetch("run")

    run_bash = lambda do |script, dir, env = {}|
      isolated = script.gsub("/tmp/fireemu-rebuild", File.join(dir, "rebuild-copy"))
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

    # 4. Invalid identical digests: empty, 63-hex, 65-hex, uppercase, and identical multiline (`64-hex + junk`).
    valid64 = "a" * 64
    [
      ["", ""],
      ["a" * 63, "a" * 63],
      ["a" * 65, "a" * 65],
      ["A" * 64, "A" * 64],
      ["#{valid64}  bin\nnot-hex  other", "#{valid64}\nnot-hex"]
    ].each_with_index do |(raw_first, raw_second), case_idx|
      Dir.mktmpdir("repro-bad-digest-#{case_idx}") do |dir|
        ws = File.join(dir, "ws")
        FileUtils.mkdir_p(ws)
        File.write(File.join(ws, "first.sha256"), raw_first)
        File.write(File.join(ws, "second.sha256"), raw_second)
        refute run_bash.call(compare_script, dir), "compare step must refuse invalid pair #{case_idx}"
      end
    end

    # 5. Mismatched valid 64-hex digests fail.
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
    assert_single_violation_refused("plan not stripping leading v on manual version") do |rel, _, _, _|
      step = rel["jobs"]["plan"]["steps"].find { |s| s["id"] == "version" }
      step["run"] = step["run"].sub("version=\"${version#v}\"\n", "")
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
    assert_single_violation_refused("reproducible compare step missing whole-string 64-hex check") do |rel, _, _, _|
      step = rel["jobs"]["reproducible"]["steps"].find { |s| s["name"] == "the two builds are byte-identical" }
      step["run"] = "set -euo pipefail\nfirst=$(awk '{print $1}' first.sha256); second=$(cat second.sha256)\ntest \"$first\" = \"$second\"\n"
    end
    assert_single_violation_refused("publish layout missing chmod 0755 restoration") do |rel, _, _, _|
      step = rel["jobs"]["publish"]["steps"].find { |s| s["name"] == "the download layout is what the scripts expect" }
      step["run"] = step["run"].sub("for bin in */bin/fireemu; do [ -f \"$bin\" ] && chmod 0755 \"$bin\"; done\n", "")
    end
    assert_single_violation_refused("publish verify-publish-inputs placed after stamp-version") do |rel, _, _, _|
      steps = rel["jobs"]["publish"]["steps"]
      v = steps.delete(steps.find { |s| s["run"].to_s.include?("verify-publish-inputs.mjs") })
      idx = steps.index { |s| s["name"] == "prepare the launcher package" }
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
    assert_single_violation_refused("formal concurrency enables cancel-in-progress") do |_, _, formal, _|
      formal["concurrency"]["cancel-in-progress"] = true
    end
    assert_single_violation_refused("formal concurrency shares group across pushes even with cancel false") do |_, _, formal, _|
      formal["concurrency"] = { "group" => "${{ github.workflow }}-${{ github.ref }}", "cancel-in-progress" => false }
    end
    assert_single_violation_refused("formal loom step swallows failure") do |_, _, formal, _|
      formal["jobs"]["loom"]["steps"].find { |s| s["run"].to_s.include?("fireemu-verification-loom") }["continue-on-error"] = true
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
      ci["jobs"]["verify"]["steps"].find { |s| s["run"].to_s.include?("fireemu-verification-loom") }["if"] = "github.event_name == 'workflow_dispatch'"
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
