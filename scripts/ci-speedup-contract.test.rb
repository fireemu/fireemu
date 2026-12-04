#!/usr/bin/env ruby
# frozen_string_literal: true

require "minitest/autorun"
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
      CiSpeedupContract.load_yaml(File.join(ROOT, ".github", "workflows", "formal-verification.yml"))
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
    when "reproducible_not_bound"
      release_doc["jobs"]["reproducible"]["steps"].reject! { |s| s.dig("with", "name") == "package-linux-x64" }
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
    when "dispatch_only_dups" then nil
    when "push_runs_kani"
      formal_doc["jobs"]["kani"].delete("if")
    when "push_runs_loom"
      formal_doc["jobs"]["loom"].delete("if")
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
      row["FormalDedup"] == "dispatch_only_dups"
  end

  def test_checked_in_workflows_satisfy_the_contract
    assert_empty CiSpeedupContract.validate_files
  end

  def test_pict_table_holds_all_factors_and_required_seeds
    assert_equal %w[ReleaseDag ReleaseTest CiTest SmokeCache FormalDedup], HEADER
    assert_operator ROWS.length, :>=, 25
    seeds = File.readlines(File.join(__dir__, "ci-speedup-contract.seed.tsv"), chomp: true).drop(1)
    raw_rows = TABLE.drop(1).map { |r| r.join("\t") }
    seeds.each { |seed| assert_includes raw_rows, seed }
  end

  def test_every_pict_row_is_accepted_or_rejected_as_specified
    ROWS.each_with_index do |row, index|
      release_doc, ci_doc, formal_doc = load_real
      apply_row(release_doc, ci_doc, formal_doc, row)
      errors = CiSpeedupContract.validate(release_doc: release_doc, ci_doc: ci_doc, formal_doc: formal_doc)
      if valid_row?(row)
        assert_empty errors, "row #{index + 1} should pass: #{row.inspect}, got #{errors.inspect}"
      else
        refute_empty errors, "row #{index + 1} should fail: #{row.inspect}"
      end
    end
  end

  def assert_single_violation_refused(label)
    release_doc, ci_doc, formal_doc = load_real
    yield release_doc, ci_doc, formal_doc
    errors = CiSpeedupContract.validate(release_doc: release_doc, ci_doc: ci_doc, formal_doc: formal_doc)
    refute_empty errors, "expected contract to refuse #{label}"
  end

  def test_each_individual_guard_rejects_its_own_violation
    assert_single_violation_refused("wrong linux runner") do |rel, _, _|
      rel["jobs"]["build-linux-x64"]["runs-on"] = "macos-latest"
    end
    assert_single_violation_refused("missing ui dependency on build-linux-x64") do |rel, _, _|
      rel["jobs"]["build-linux-x64"]["needs"] = ["plan"]
    end
    assert_single_violation_refused("missing archive upload on build-linux-x64") do |rel, _, _|
      rel["jobs"]["build-linux-x64"]["steps"].reject! { |s| s.dig("with", "name") == "archive-linux-x64" }
    end
    assert_single_violation_refused("plan not excluding linux-x64") do |rel, _, _|
      rel["jobs"]["plan"]["steps"].find { |s| s["id"] == "matrix" }["run"] = 'echo "other_platforms=$(node npm/scripts/matrix.mjs)" >> "$GITHUB_OUTPUT"'
    end
    assert_single_violation_refused("verify-artifact waiting on full build") do |rel, _, _|
      rel["jobs"]["verify-artifact"]["needs"] = %w[plan build]
    end
    assert_single_violation_refused("reproducible missing package download") do |rel, _, _|
      rel["jobs"]["reproducible"]["steps"].reject! { |s| s.dig("with", "name") == "package-linux-x64" }
    end
    assert_single_violation_refused("reproducible missing packaged binary sha256") do |rel, _, _|
      rel["jobs"]["reproducible"]["steps"].reject! { |s| s["run"].to_s.include?("npm/platforms/build/linux-x64/bin/fireemu") }
    end
    assert_single_violation_refused("release test fail-fast enabled") do |rel, _, _|
      rel["jobs"]["test"]["strategy"]["fail-fast"] = true
    end
    assert_single_violation_refused("release test wrong shards") do |rel, _, _|
      rel["jobs"]["test"]["strategy"]["matrix"]["shard"] = ["1/1"]
    end
    assert_single_violation_refused("release leak_fixture continue-on-error") do |rel, _, _|
      rel["jobs"]["test"]["steps"].find { |s| s["run"].to_s.include?("leak_fixture --profile pr") }["continue-on-error"] = true
    end
    assert_single_violation_refused("ci test fail-fast enabled") do |_, ci, _|
      ci["jobs"]["test"]["strategy"]["fail-fast"] = true
    end
    assert_single_violation_refused("ci test wrong shards") do |_, ci, _|
      ci["jobs"]["test"]["strategy"]["matrix"]["shard"] = ["1/1"]
    end
    assert_single_violation_refused("ci test bad job name prefix") do |_, ci, _|
      ci["jobs"]["test"]["name"] = "linux-shard-${{ matrix.shard }}"
    end
    assert_single_violation_refused("ci test single gate continue-on-error") do |_, ci, _|
      ci["jobs"]["test"]["steps"].find { |s| s["run"].to_s.include?("compat-check") }["continue-on-error"] = true
    end
    assert_single_violation_refused("smoke job saves cache") do |_, ci, _|
      cache = ci["jobs"]["sdk-smoke-go"]["steps"].find { |s| s["uses"].to_s.start_with?("Swatinem/rust-cache@") }
      cache["with"]["save-if"] = "true"
    end
    assert_single_violation_refused("smoke job adds isolated cache key") do |_, ci, _|
      cache = ci["jobs"]["functions-python"]["steps"].find { |s| s["uses"].to_s.start_with?("Swatinem/rust-cache@") }
      cache["with"]["key"] = "functions-python"
    end
    assert_single_violation_refused("formal kani runs on push") do |_, _, formal|
      formal["jobs"]["kani"].delete("if")
    end
    assert_single_violation_refused("formal loom runs on push") do |_, _, formal|
      formal["jobs"]["loom"].delete("if")
    end
    assert_single_violation_refused("formal lean keeps 4 shards") do |_, _, formal|
      formal["jobs"]["lean"]["strategy"]["matrix"]["shard"] = [1, 2, 3, 4]
    end
  end
end
