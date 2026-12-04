#!/usr/bin/env ruby
# frozen_string_literal: true

# Structural contract for CI and release workflow speedups:
# 1. release.yml builds linux-x64 in its own early job so verify-artifact, strict-production and
#    reproducible do not wait on macOS/Windows builds, while publish still gates on every job and
#    reproducible compares directly against the packaged linux-x64 binary.
# 2. release.yml's test job runs across two non-fail-fast shards and preserves the isolated
#    leak_fixture gate.
# 3. ci.yml's Linux test job runs across two non-fail-fast shards while keeping all five single-run
#    repository checks active.
# 4. ci.yml's third-party SDK smoke jobs share the pr-normal target/normal Rust cache strictly in
#    read-only mode (cache-mode: read, save-if: "false") instead of isolated never-saved keys.
# 5. formal-verification.yml keeps Quint, TLA+ and Lean unconditional on pushes to main, while
#    avoiding duplicate main-push runs of Kani (covered by kani.yml) and Loom (covered by ci.yml).

require "yaml"

module CiSpeedupContract
  ROOT = File.expand_path("..", __dir__)

  REQUIRED_PUBLISH_NEEDS = %w[
    build
    build-linux-x64
    plan
    reproducible
    strict-production
    test
    verify-artifact
  ].freeze

  CI_SINGLE_CHECKS = [
    "FIREEMU_REQUIRE_NON_LOOPBACK_TEST",
    "cargo run -p limit-catalog-gen -- check",
    "cargo run -p traceability-check",
    "cargo run -p compat-check",
    "cargo run -p config-schema-check"
  ].freeze

  SMOKE_JOBS = %w[sdk-smoke-python functions-python sdk-smoke-go].freeze

  module_function

  def load_yaml(path)
    YAML.safe_load(File.read(path), aliases: true)
  end

  def validate_files(
    release_path: File.join(ROOT, ".github", "workflows", "release.yml"),
    ci_path: File.join(ROOT, ".github", "workflows", "ci.yml"),
    formal_path: File.join(ROOT, ".github", "workflows", "formal-verification.yml")
  )
    validate(
      release_doc: load_yaml(release_path),
      ci_doc: load_yaml(ci_path),
      formal_doc: load_yaml(formal_path)
    )
  end

  def validate(release_doc:, ci_doc:, formal_doc:)
    errors = []
    check_release_dag(release_doc, errors)
    check_release_test(release_doc, errors)
    check_ci_test(ci_doc, errors)
    check_smoke_cache(ci_doc, errors)
    check_formal_dedup(formal_doc, errors)
    errors
  end

  def check_release_dag(doc, errors)
    jobs = doc.is_a?(Hash) ? doc["jobs"] : nil
    unless jobs.is_a?(Hash)
      errors << "release.yml must define jobs"
      return
    end

    linux_job = jobs["build-linux-x64"]
    if linux_job.is_a?(Hash)
      errors << "build-linux-x64 must run on ubuntu-latest" unless linux_job["runs-on"] == "ubuntu-latest"
      errors << "build-linux-x64 must need plan and ui" unless Array(linux_job["needs"]).sort == %w[plan ui]
      uploads = Array(linux_job["steps"]).select { |s| s.is_a?(Hash) && s["uses"].to_s.start_with?("actions/upload-artifact@") }
                                         .map { |s| s.dig("with", "name") }
      errors << "build-linux-x64 must upload package-linux-x64 and archive-linux-x64" unless uploads.sort == %w[archive-linux-x64 package-linux-x64]
    else
      errors << "release.yml must define early job build-linux-x64"
    end

    plan_runs = Array(jobs.dig("plan", "steps")).map { |s| s["run"] if s.is_a?(Hash) }.compact.join("\n")
    errors << "release plan must exclude linux-x64 from other_platforms" unless plan_runs.include?("node npm/scripts/matrix.mjs --exclude linux-x64")
    errors << "release build matrix must read needs.plan.outputs.other_platforms" unless jobs.dig("build", "strategy", "matrix", "platform") == "${{ fromJSON(needs.plan.outputs.other_platforms) }}"

    %w[verify-artifact strict-production].each do |downstream|
      needs = Array(jobs.dig(downstream, "needs")).sort
      errors << "#{downstream} must depend on [build-linux-x64, plan] without waiting for full build matrix, got #{needs.inspect}" unless needs == %w[build-linux-x64 plan]
    end

    repro = jobs["reproducible"]
    if repro.is_a?(Hash)
      repro_needs = Array(repro["needs"]).sort
      errors << "reproducible must depend on [build-linux-x64, plan, ui], got #{repro_needs.inspect}" unless repro_needs == %w[build-linux-x64 plan ui]
      downloads = Array(repro["steps"]).select { |s| s.is_a?(Hash) && s["uses"].to_s.start_with?("actions/download-artifact@") }
                                       .map { |s| s.dig("with", "name") }
      repro_runs = Array(repro["steps"]).map { |s| s["run"] if s.is_a?(Hash) }.compact.join("\n")
      errors << "reproducible must download package-linux-x64 and hash its binary" unless downloads.include?("package-linux-x64") && repro_runs.include?("sha256sum npm/platforms/build/linux-x64/bin/fireemu")
    else
      errors << "release.yml must define reproducible"
    end

    publish_needs = Array(jobs.dig("publish", "needs")).sort
    errors << "release publish must depend on #{REQUIRED_PUBLISH_NEEDS.inspect}, got #{publish_needs.inspect}" unless publish_needs == REQUIRED_PUBLISH_NEEDS
  end

  def check_release_test(doc, errors)
    test_job = doc.is_a?(Hash) ? doc.dig("jobs", "test") : nil
    unless test_job.is_a?(Hash)
      errors << "release.yml must define test job"
      return
    end
    strategy = test_job["strategy"]
    errors << "release test job must disable fail-fast" unless strategy.is_a?(Hash) && strategy["fail-fast"] == false
    errors << 'release test job must shard across ["1/2", "2/2"]' unless strategy.is_a?(Hash) && strategy.dig("matrix", "shard") == %w[1/2 2/2]

    steps = Array(test_job["steps"]).select { |s| s.is_a?(Hash) }
    partition_step = steps.find { |s| s["run"].to_s.include?("cargo nextest run --workspace --profile pr -E 'not binary(leak_fixture)' --partition count:${{ matrix.shard }}") }
    errors << "release test job must run partitioned workspace suite unconditionally" unless partition_step && !partition_step.key?("if") && !partition_step.key?("continue-on-error")

    leak_step = steps.find { |s| s["run"].to_s.include?("cargo nextest run -p fireemu --test leak_fixture --profile pr") }
    valid_leak_if = leak_step && (!leak_step.key?("if") || leak_step["if"] == "matrix.shard == '1/2'")
    errors << "release test job must run leak_fixture without continue-on-error" unless leak_step && valid_leak_if && !leak_step.key?("continue-on-error")
  end

  def check_ci_test(doc, errors)
    test_job = doc.is_a?(Hash) ? doc.dig("jobs", "test") : nil
    unless test_job.is_a?(Hash)
      errors << "ci.yml must define test job"
      return
    end
    errors << "ci test job name must start with 'tests (' for ci counts compatibility" unless test_job["name"].to_s.start_with?("tests (")
    strategy = test_job["strategy"]
    errors << "ci test job must disable fail-fast" unless strategy.is_a?(Hash) && strategy["fail-fast"] == false
    errors << 'ci test job must shard across ["1/2", "2/2"]' unless strategy.is_a?(Hash) && strategy.dig("matrix", "shard") == %w[1/2 2/2]

    steps = Array(test_job["steps"]).select { |s| s.is_a?(Hash) }
    partition_step = steps.find { |s| s["run"].to_s.include?("cargo nextest run --workspace --profile pr --partition count:${{ matrix.shard }}") }
    errors << "ci test job must run partitioned workspace suite unconditionally" unless partition_step && !partition_step.key?("if") && !partition_step.key?("continue-on-error")

    CI_SINGLE_CHECKS.each do |marker|
      step = steps.find { |s| s["run"].to_s.include?(marker) || s.dig("env", marker) == "1" }
      valid_if = step && (!step.key?("if") || step["if"] == "matrix.shard == '1/2'")
      errors << "ci test job must keep single-run check #{marker} active" unless step && valid_if && !step.key?("continue-on-error")
    end
  end

  def check_smoke_cache(doc, errors)
    jobs = doc.is_a?(Hash) ? doc["jobs"] : nil
    unless jobs.is_a?(Hash)
      errors << "ci.yml must define jobs"
      return
    end
    SMOKE_JOBS.each do |name|
      job = jobs[name]
      unless job.is_a?(Hash)
        errors << "ci.yml must define #{name}"
        next
      end
      mode = job.fetch("cache-mode", doc["cache-mode"])
      errors << "#{name} must keep read-only cache-mode, got #{mode.inspect}" unless %w[read none].include?(mode)
      errors << "#{name} must set CARGO_TARGET_DIR to target/normal" unless job.dig("env", "CARGO_TARGET_DIR") == "target/normal"
      cache = Array(job["steps"]).find { |s| s.is_a?(Hash) && s["uses"].to_s.start_with?("Swatinem/rust-cache@") }
      with_cfg = cache.is_a?(Hash) ? cache["with"].to_h : {}
      errors << "#{name} must read shared-key pr-normal into target/normal" unless with_cfg["shared-key"] == "pr-normal" && with_cfg["workspaces"] == ". -> target/normal"
      errors << "#{name} must never save to the shared cache" unless with_cfg["save-if"].to_s == "false"
      errors << "#{name} must not set an isolated unwritten cache key" if with_cfg.key?("key")
    end
  end

  def check_formal_dedup(doc, errors)
    jobs = doc.is_a?(Hash) ? doc["jobs"] : nil
    unless jobs.is_a?(Hash)
      errors << "formal-verification.yml must define jobs"
      return
    end
    %w[kani loom].each do |dup_job|
      job = jobs[dup_job]
      errors << "formal-verification #{dup_job} must run on workflow_dispatch only to avoid duplicating dedicated workflows on main push" unless job.is_a?(Hash) && job["if"] == "github.event_name == 'workflow_dispatch'"
    end
    %w[quint tla lean].each do |required_job|
      job = jobs[required_job]
      errors << "formal-verification #{required_job} must run unconditionally on main push" unless job.is_a?(Hash) && !job.key?("if") && !job.key?("continue-on-error")
    end
    lean_shards = jobs.dig("lean", "strategy", "matrix", "shard")
    errors << "formal-verification lean must use 2 shards [1, 2], got #{lean_shards.inspect}" unless lean_shards == [1, 2]
  end
end

if $PROGRAM_NAME == __FILE__
  found = CiSpeedupContract.validate_files
  abort(found.join("\n")) unless found.empty?
  puts "CI speedup contract passed"
end
