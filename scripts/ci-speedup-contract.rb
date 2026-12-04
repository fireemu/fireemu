#!/usr/bin/env ruby
# frozen_string_literal: true

# Structural contract for CI and release workflow speedups:
# 1. release.yml builds linux-x64 in its own early job so verify-artifact, strict-production and
#    reproducible do not wait on macOS/Windows builds, while publish still gates on every job,
#    verifies every declared platform package and archive before stamping/checksums/attestation/publish,
#    and reproducible propagates sha256sum failures and validates whole-string 64-hex SHA-256 digests.
# 2. release.yml's test job runs across two non-fail-fast shards and preserves the isolated
#    leak_fixture gate.
# 3. ci.yml's Linux test job runs across two non-fail-fast shards while keeping all five single-run
#    repository checks active.
# 4. ci.yml's third-party SDK smoke jobs share the pr-normal target/normal Rust cache strictly in
#    read-only mode (cache-mode: read, save-if: "false") instead of isolated never-saved keys.
# 5. Every main push (both normal code changes and site/**-only changes, including consecutive
#    pushes and overlapping manual dispatches) runs Loom to completion once via formal-verification.yml
#    without cancelling prior commits, while PRs and manual ci dispatches run Loom in ci.yml's verify
#    job, Kani runs once via kani.yml (whose own scripts/kani-ci-contract.rb pins ref-level
#    cancel-in-progress: true to match ci.yml/conformance.yml/quint.yml), and Quint/TLA+/Lean stay
#    unconditional on main.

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

  SAMPLE_MAIN_PATHS = %w[
    crates/fireemu/src/lib.rs
    site/astro.config.mjs
    site/src/content/docs/index.mdx
  ].freeze

  EXPECTED_FORMAL_CONCURRENCY_GROUP =
    "${{ github.workflow }}-${{ github.event_name }}-${{ github.event_name == 'push' && github.sha || github.run_id }}"

  OVERLAPPING_MAIN_EVENTS = [
    { event: "push", ref: "refs/heads/main", sha: "1111111111111111111111111111111111111111", run_id: "101", path: "crates/fireemu/src/lib.rs" },
    { event: "push", ref: "refs/heads/main", sha: "2222222222222222222222222222222222222222", run_id: "102", path: "site/astro.config.mjs" },
    { event: "push", ref: "refs/heads/main", sha: "3333333333333333333333333333333333333333", run_id: "103", path: "site/src/content/docs/index.mdx" },
    { event: "workflow_dispatch", target: "formal", ref: "refs/heads/main", sha: "2222222222222222222222222222222222222222", run_id: "104", path: "site/astro.config.mjs" },
    { event: "workflow_dispatch", target: "ci", ref: "refs/heads/work/feature", sha: "4444444444444444444444444444444444444444", run_id: "105", path: "crates/fireemu/src/lib.rs" }
  ].freeze

  module_function

  def load_yaml(path)
    YAML.safe_load(File.read(path), aliases: true)
  end

  def validate_files(
    release_path: File.join(ROOT, ".github", "workflows", "release.yml"),
    ci_path: File.join(ROOT, ".github", "workflows", "ci.yml"),
    formal_path: File.join(ROOT, ".github", "workflows", "formal-verification.yml"),
    kani_path: File.join(ROOT, ".github", "workflows", "kani.yml")
  )
    validate(
      release_doc: load_yaml(release_path),
      ci_doc: load_yaml(ci_path),
      formal_doc: load_yaml(formal_path),
      kani_doc: load_yaml(kani_path)
    )
  end

  def validate(release_doc:, ci_doc:, formal_doc:, kani_doc: load_yaml(File.join(ROOT, ".github", "workflows", "kani.yml")))
    errors = []
    check_release_dag(release_doc, ci_doc, errors)
    check_release_test(release_doc, errors)
    check_ci_test(ci_doc, errors)
    check_smoke_cache(ci_doc, errors)
    check_formal_dedup(ci_doc, formal_doc, kani_doc, errors)
    errors
  end

  def check_release_dag(doc, ci_doc, errors)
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

    plan_steps = Array(jobs.dig("plan", "steps")).select { |s| s.is_a?(Hash) }
    plan_runs = plan_steps.map { |s| s["run"] }.compact.join("\n")
    errors << "release plan must exclude linux-x64 from other_platforms" unless plan_runs.include?("node npm/scripts/matrix.mjs --exclude linux-x64")
    version_step = plan_steps.find { |s| s["id"] == "version" }
    errors << "release plan must normalize manual inputs.version by stripping a leading v" unless version_step && version_step["run"].to_s.include?('version="${INPUT_VERSION:-0.0.0-dev}"') && version_step["run"].to_s.include?('version="${version#v}"')
    errors << "release build matrix must read needs.plan.outputs.other_platforms" unless jobs.dig("build", "strategy", "matrix", "platform") == "${{ fromJSON(needs.plan.outputs.other_platforms) }}"

    %w[verify-artifact strict-production].each do |downstream|
      needs = Array(jobs.dig(downstream, "needs")).sort
      errors << "#{downstream} must depend on [build-linux-x64, plan] without waiting for full build matrix, got #{needs.inspect}" unless needs == %w[build-linux-x64 plan]
    end

    check_reproducible(jobs["reproducible"], errors)

    publish_needs = Array(jobs.dig("publish", "needs")).sort
    errors << "release publish must depend on #{REQUIRED_PUBLISH_NEEDS.inspect}, got #{publish_needs.inspect}" unless publish_needs == REQUIRED_PUBLISH_NEEDS
    check_publish_completeness_gate(jobs["publish"], ci_doc, errors)
  end

  def check_reproducible(repro, errors)
    unless repro.is_a?(Hash)
      errors << "release.yml must define reproducible"
      return
    end
    repro_needs = Array(repro["needs"]).sort
    errors << "reproducible must depend on [build-linux-x64, plan, ui], got #{repro_needs.inspect}" unless repro_needs == %w[build-linux-x64 plan ui]
    steps = Array(repro["steps"]).select { |s| s.is_a?(Hash) }
    downloads = steps.select { |s| s["uses"].to_s.start_with?("actions/download-artifact@") }
                     .map { |s| s.dig("with", "name") }
    errors << "reproducible must download package-linux-x64" unless downloads.include?("package-linux-x64")

    first_step = steps.find { |s| s["name"] == "digest of the packaged linux-x64 binary" }
    first_run = first_step ? first_step["run"].to_s : ""
    errors << "reproducible packaged digest step must propagate pipeline errors with set -euo pipefail" unless first_step && !first_step.key?("if") && !first_step.key?("continue-on-error") && first_run.include?("set -euo pipefail") && first_run.include?("sha256sum npm/platforms/build/linux-x64/bin/fireemu")

    second_step = steps.find { |s| s["name"] == "second build, from a copy under another path" }
    second_run = second_step ? second_step["run"].to_s : ""
    errors << "reproducible rebuild digest step must propagate pipeline errors with set -euo pipefail" unless second_step && !second_step.key?("if") && !second_step.key?("continue-on-error") && second_run.include?("set -euo pipefail") && second_run.include?("sha256sum target/x86_64-unknown-linux-musl/release/fireemu")

    compare_step = steps.find { |s| s["name"] == "the two builds are byte-identical" }
    compare_run = compare_step ? compare_step["run"].to_s : ""
    has_hex_checks = compare_run.include?('[[ "$first" != *$\'\n\'* && "$first" =~ ^[0-9a-f]{64}$ ]]') &&
                     compare_run.include?('[[ "$second" != *$\'\n\'* && "$second" =~ ^[0-9a-f]{64}$ ]]')
    errors << "reproducible comparison step must validate whole-variable 64-hex SHA-256 digests before comparing" unless compare_step && !compare_step.key?("if") && !compare_step.key?("continue-on-error") && compare_run.include?("set -euo pipefail") && has_hex_checks && compare_run.include?('test "$first" = "$second"')
  end

  def check_publish_completeness_gate(publish_job, ci_doc, errors)
    unless publish_job.is_a?(Hash)
      errors << "release.yml must define publish job"
      return
    end
    steps = Array(publish_job["steps"]).select { |s| s.is_a?(Hash) }
    layout_idx = steps.index { |s| s["name"] == "the download layout is what the scripts expect" }
    layout_run = layout_idx ? steps[layout_idx]["run"].to_s : ""
    errors << "release publish layout step must restore 0755 on Unix binaries stripped by download-artifact" unless layout_run.include?('for bin in */bin/fireemu; do [ -f "$bin" ] && chmod 0755 "$bin"; done')
    verify_idx = steps.index { |s| s["run"].to_s == 'node npm/scripts/verify-publish-inputs.mjs "$VERSION"' }
    stamp_idx = steps.index { |s| s["run"].to_s.include?("node npm/scripts/stamp-version.mjs") }
    checksums_idx = steps.index { |s| s["name"] == "checksums" }
    publish_pkg_idx = steps.index { |s| s["name"] == "publish the platform packages" }

    verify_step = verify_idx ? steps[verify_idx] : nil
    valid_verify = verify_step &&
                   !verify_step.key?("if") &&
                   !verify_step.key?("continue-on-error") &&
                   verify_step.dig("env", "VERSION") == "${{ needs.plan.outputs.version }}" &&
                   layout_idx && stamp_idx && checksums_idx && publish_pkg_idx &&
                   layout_idx < verify_idx && verify_idx < stamp_idx && stamp_idx < checksums_idx && checksums_idx < publish_pkg_idx
    errors << "release publish must verify built platform packages and archives right after layout setup and before stamp-version/checksums/publish" unless valid_verify

    package_runs = ci_doc.is_a?(Hash) ? Array(ci_doc.dig("jobs", "package", "steps")).map { |s| s["run"] if s.is_a?(Hash) }.compact : []
    errors << "ci package job must run verify-publish-inputs.test.mjs" unless package_runs.include?("node --test npm/scripts/verify-publish-inputs.test.mjs")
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

  def path_matches_glob?(path, pattern)
    return true if pattern == "**"

    if pattern.end_with?("/**")
      prefix = pattern.delete_suffix("/**")
      path == prefix || path.start_with?("#{prefix}/")
    else
      File.fnmatch?(pattern, path, File::FNM_PATHNAME)
    end
  end

  def workflow_triggers_main_push?(doc, sample_path)
    trigger = doc.is_a?(Hash) ? (doc["on"] || doc[true]) : nil
    push_cfg = trigger.is_a?(Hash) ? trigger["push"] : nil
    return false unless push_cfg.is_a?(Hash) && Array(push_cfg["branches"]).include?("main")

    paths_ignore = Array(push_cfg["paths-ignore"])
    return false if paths_ignore.any? { |pat| path_matches_glob?(sample_path, pat) }

    paths = push_cfg["paths"]
    return true unless paths.is_a?(Array) && !paths.empty?

    matched = false
    paths.each do |rule|
      if rule.start_with?("!")
        matched = false if path_matches_glob?(sample_path, rule.delete_prefix("!"))
      elsif path_matches_glob?(sample_path, rule)
        matched = true
      end
    end
    matched
  end

  def condition_allows_event?(cond, event_name)
    return true if cond.nil?

    stripped = cond.to_s.strip
    return event_name == "workflow_dispatch" if stripped == "github.event_name == 'workflow_dispatch'"
    return event_name != "push" if stripped == "github.event_name != 'push'"

    false
  end

  def resolve_concurrency_group(template, workflow_name:, event:, ref:, sha:, run_id:)
    template.to_s.gsub(/\$\{\{\s*(.*?)\s*\}\}/) do
      expr = Regexp.last_match(1)
      case expr
      when "github.workflow" then workflow_name
      when "github.event_name" then event
      when "github.ref" then ref
      when "github.sha" then sha
      when "github.run_id" then run_id
      when "github.event_name == 'push' && github.sha || github.run_id"
        event == "push" ? sha : run_id
      else
        expr
      end
    end
  end

  # Simulates a burst of overlapping events arriving while earlier runs are still in progress,
  # applying GitHub Actions concurrency cancellation (`cancel-in-progress: true` cancels earlier
  # in-flight runs in the same concurrency group). Returns a map from event index to completed Loom runs.
  def completed_loom_runs_for_overlapping_events(ci_doc, formal_doc, events)
    in_flight = []
    events.each_with_index do |ev, idx|
      [
        ["ci", ci_doc, ev[:event] == "push" ? workflow_triggers_main_push?(ci_doc, ev[:path]) : (ev[:target] == "ci" && (ci_doc["on"] || ci_doc[true]).key?(ev[:event]))],
        ["formal", formal_doc, ev[:event] == "push" ? workflow_triggers_main_push?(formal_doc, ev[:path]) : (ev[:target] == "formal" && (formal_doc["on"] || formal_doc[true]).key?(ev[:event]))]
      ].each do |wf_key, doc, triggered|
        next unless triggered

        loom_runs = if wf_key == "ci"
                      verify = doc.dig("jobs", "verify")
                      step = verify.is_a?(Hash) ? Array(verify["steps"]).find { |s| s.is_a?(Hash) && s["run"].to_s.include?("fireemu-verification-loom") } : nil
                      verify.is_a?(Hash) && condition_allows_event?(verify["if"], ev[:event]) && step && condition_allows_event?(step["if"], ev[:event]) && !step.key?("continue-on-error")
                    else
                      loom_job = doc.dig("jobs", "loom")
                      step = loom_job.is_a?(Hash) ? Array(loom_job["steps"]).find { |s| s.is_a?(Hash) && s["run"].to_s.include?("fireemu-verification-loom") } : nil
                      loom_job.is_a?(Hash) && condition_allows_event?(loom_job["if"], ev[:event]) && !loom_job.key?("continue-on-error") && step && condition_allows_event?(step["if"], ev[:event]) && !step.key?("continue-on-error")
                    end
        next unless loom_runs

        conc = doc["concurrency"].is_a?(Hash) ? doc["concurrency"] : {}
        group = conc["group"] ? resolve_concurrency_group(conc["group"], workflow_name: doc["name"].to_s, event: ev[:event], ref: ev[:ref], sha: ev[:sha], run_id: ev[:run_id]) : nil
        cancel = conc["cancel-in-progress"] == true
        in_flight.each { |r| r[:cancelled] = true if group && cancel && r[:wf] == wf_key && r[:group] == group }
        in_flight << { idx: idx, wf: wf_key, group: group, cancelled: false }
      end
    end

    counts = Hash.new(0)
    in_flight.each { |r| counts[r[:idx]] += 1 unless r[:cancelled] }
    events.each_index.map { |i| counts[i] }
  end

  def loom_runs_for_main_push(ci_doc, formal_doc, sample_path)
    completed_loom_runs_for_overlapping_events(
      ci_doc,
      formal_doc,
      [{ event: "push", ref: "refs/heads/main", sha: "deadbeef", run_id: "1", path: sample_path }]
    ).first
  end

  def kani_runs_for_main_push(kani_doc, formal_doc, sample_path)
    count = 0
    if workflow_triggers_main_push?(kani_doc, sample_path)
      kani_job = kani_doc.dig("jobs", "kani")
      count += 1 if kani_job.is_a?(Hash) && condition_allows_event?(kani_job["if"], "push") && !kani_job.key?("continue-on-error")
    end
    if workflow_triggers_main_push?(formal_doc, sample_path)
      formal_kani = formal_doc.dig("jobs", "kani")
      count += 1 if formal_kani.is_a?(Hash) && condition_allows_event?(formal_kani["if"], "push") && !formal_kani.key?("continue-on-error")
    end
    count
  end

  def check_formal_dedup(ci_doc, formal_doc, kani_doc, errors)
    formal_jobs = formal_doc.is_a?(Hash) ? formal_doc["jobs"] : nil
    unless formal_jobs.is_a?(Hash)
      errors << "formal-verification.yml must define jobs"
      return
    end

    formal_conc = formal_doc["concurrency"]
    errors << "formal-verification concurrency must isolate each main push SHA and manual run without cancel-in-progress" unless formal_conc.is_a?(Hash) && formal_conc["cancel-in-progress"] == false && formal_conc["group"] == EXPECTED_FORMAL_CONCURRENCY_GROUP

    kani_job = formal_jobs["kani"]
    errors << "formal-verification kani must run on workflow_dispatch only" unless kani_job.is_a?(Hash) && kani_job["if"] == "github.event_name == 'workflow_dispatch'"

    %w[quint loom tla lean].each do |required_job|
      job = formal_jobs[required_job]
      errors << "formal-verification #{required_job} must run unconditionally on main push" unless job.is_a?(Hash) && !job.key?("if") && !job.key?("continue-on-error")
    end

    formal_loom_cache = Array(formal_jobs.dig("loom", "steps")).find { |s| s.is_a?(Hash) && s["uses"].to_s.start_with?("Swatinem/rust-cache@") }
    errors << "formal-verification loom must save pr-loom cache on refs/heads/main" unless formal_loom_cache && formal_loom_cache.dig("with", "shared-key") == "pr-loom" && formal_loom_cache.dig("with", "save-if") == "${{ github.ref == 'refs/heads/main' }}"

    ci_verify = ci_doc.is_a?(Hash) ? ci_doc.dig("jobs", "verify") : nil
    if ci_verify.is_a?(Hash)
      verify_steps = Array(ci_verify["steps"]).select { |s| s.is_a?(Hash) }
      ci_loom_cache = verify_steps.find { |s| s["uses"].to_s.start_with?("Swatinem/rust-cache@") && s.dig("with", "shared-key") == "pr-loom" }
      ci_loom_run = verify_steps.find { |s| s["run"].to_s.include?("fireemu-verification-loom") }
      errors << "ci verify pr-loom cache must run on non-push triggers with save-if false" unless ci_loom_cache && ci_loom_cache["if"] == "github.event_name != 'push'" && ci_loom_cache.dig("with", "save-if").to_s == "false"
      errors << "ci verify loom scenarios must run on pull_request and workflow_dispatch (github.event_name != 'push')" unless ci_loom_run && ci_loom_run["if"] == "github.event_name != 'push'" && !ci_loom_run.key?("continue-on-error")
    else
      errors << "ci.yml must define verify job"
    end

    SAMPLE_MAIN_PATHS.each do |sample_path|
      kani_count = kani_runs_for_main_push(kani_doc, formal_doc, sample_path)
      errors << "main push touching #{sample_path} must run Kani exactly once, got #{kani_count}" unless kani_count == 1
    end

    overlapping_counts = completed_loom_runs_for_overlapping_events(ci_doc, formal_doc, OVERLAPPING_MAIN_EVENTS)
    errors << "overlapping main pushes and manual dispatches must each complete Loom once, got #{overlapping_counts.inspect}" unless overlapping_counts == [1, 1, 1, 1, 1]

    lean_shards = formal_jobs.dig("lean", "strategy", "matrix", "shard")
    errors << "formal-verification lean must use 2 shards [1, 2], got #{lean_shards.inspect}" unless lean_shards == [1, 2]
  end
end

if $PROGRAM_NAME == __FILE__
  found = CiSpeedupContract.validate_files
  abort(found.join("\n")) unless found.empty?
  puts "CI speedup contract passed"
end
