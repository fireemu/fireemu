#!/usr/bin/env ruby
# Validate original workflow YAML; action-level save settings do not bound cache tokens.
require "yaml"
require_relative "actions-lock-contract"

module ActionsSecurityContract
  MODES = %w[read write write-only none].freeze
  SDK_JOB = "latest-sdk-under-exec"

  def self.inspect_node(node, path, errors)
    case node
    when Psych::Nodes::Mapping
      seen = []
      node.children.each_slice(2) do |key, value|
        unless key.is_a?(Psych::Nodes::Scalar)
          errors << "mapping keys must be scalars"
          next
        end
        name = key.value
        errors << "duplicate key #{(path + [name]).join('.')}" if seen.include?(name)
        seen << name
        errors << "YAML merge keys are forbidden" if name == "<<"
        if name == "cache-mode"
          allowed = path.empty? || (path.length == 2 && path.first == "jobs")
          errors << "cache-mode has an invalid location" unless allowed
          errors << "cache-mode must be a literal mode" unless value.is_a?(Psych::Nodes::Scalar) && MODES.include?(value.value)
        end
        inspect_node(value, path + [name], errors)
      end
    when Psych::Nodes::Alias
      errors << "YAML aliases are forbidden"
    else
      node.children&.each_with_index { |child, index| inspect_node(child, path + [index], errors) }
    end
  end

  # Whether a step restores or saves a dependency cache: the cache action, or the cache input of a setup action.
  def self.caches?(steps)
    steps.any? do |step|
      action = step["uses"].to_s.split("@").first.to_s
      action.start_with?("actions/cache") || (action.start_with?("actions/setup-") && step.dig("with", "cache"))
    end
  end

  # `lock` is the parsed workflow lockfile (ActionsLockContract.parse), or nil for a workflow outside it.
  def self.violations(source, name:, lock: nil)
    errors = []
    tree = Psych.parse(source)
    return ["workflow must be a mapping"] unless tree&.root.is_a?(Psych::Nodes::Mapping)
    inspect_node(tree.root, [], errors)
    return errors unless errors.empty?
    workflow = YAML.safe_load(source, aliases: false)
    jobs = workflow.fetch("jobs")
    return ["jobs must be a mapping"] unless jobs.is_a?(Hash)
    jobs.each do |job_name, job|
      next unless job.is_a?(Hash)
      path = "#{File.dirname(ActionsLockContract::LOCK_PATH)}/#{name}"
      uses = [[job["uses"], true], *job.fetch("steps", []).map { |step| [step["uses"], false] }].reject { |use, _| use.nil? }
      uses.each do |use, reusable|
        problem = ActionsLockContract.problem(lock, path, use, reusable: reusable)
        errors << "#{job_name}: #{problem}" if problem
      end
    end
    if name == "sdk-latest.yml"
      job = jobs.fetch(SDK_JOB)
      effective = job.fetch("cache-mode", workflow["cache-mode"])
      errors << "SDK execution must have effective read-only cache access" unless %w[read none].include?(effective)
      steps = job.fetch("steps")
      checkout = steps.find { |step| step["uses"].to_s.start_with?("actions/checkout@") }
      errors << "SDK checkout must not persist credentials" unless checkout&.dig("with", "persist-credentials") == false
      errors << "SDK job must not use a cache action" if caches?(steps)
      runs = steps.map { |step| step.fetch("run", "") }.join("\n")
      ["npm view firebase-admin version", "npm view firebase version", "npm install --ignore-scripts", "storage.mjs", "client.mjs"].each do |command|
        errors << "SDK latest smoke must retain #{command}" unless runs.include?(command)
      end
    end
    if name == "ci.yml"
      # The Python and Go Admin SDK jobs run third-party SDK code under `fireemu exec`, like sdk-latest.
      %w[sdk-smoke-python sdk-smoke-go functions-python].each do |smoke|
        job = jobs.fetch(smoke)
        effective = job.fetch("cache-mode", workflow["cache-mode"])
        errors << "#{smoke} must have effective read-only cache access" unless %w[read none].include?(effective)
        steps = job.fetch("steps")
        checkout = steps.find { |step| step["uses"].to_s.start_with?("actions/checkout@") }
        errors << "#{smoke} checkout must not persist credentials" unless checkout&.dig("with", "persist-credentials") == false
        errors << "#{smoke} must not use a cache action" if caches?(steps)
      end
    end
    if name == "release.yml"
      jobs.each do |job_name, job|
        job.fetch("steps", []).each do |step|
          errors << "#{job_name}: release must not consume dependency caches" if caches?([step])
        end
      end
    end
    # No workflow other than upstream-watch.yml may reference the upstream-watch environment.
    if name != "upstream-watch.yml"
      jobs.each do |job_name, job|
        next unless job.is_a?(Hash)
        env_val = job["environment"]
        env_name = env_val.is_a?(Hash) ? env_val["name"] : env_val
        errors << "#{job_name}: only upstream-watch.yml may use environment upstream-watch" if env_name.to_s == "upstream-watch"
      end
    end
    if name == "upstream-watch.yml"
      triggers = workflow.key?("on") ? workflow["on"] : workflow[true]
      allowed_triggers = %w[schedule workflow_dispatch]
      unless triggers.is_a?(Hash) && !triggers.empty? && (triggers.keys - allowed_triggers).empty?
        errors << "upstream-watch.yml must only trigger on schedule and workflow_dispatch"
      end
      top_perms = workflow["permissions"]
      errors << "upstream-watch.yml must declare empty top-level permissions ({})" unless top_perms == {}
      expected_jobs = {
        "collect" => { "contents" => "read", "issues" => "read" },
        "triage" => { "contents" => "read", "actions" => "read", "id-token" => "write" },
        "open-issues" => { "contents" => "read", "issues" => "write" },
      }
      errors << "upstream-watch.yml jobs must be exactly #{expected_jobs.keys.join(', ')}" unless jobs.keys.sort == expected_jobs.keys.sort
      expected_jobs.each do |job_name, want_perms|
        job = jobs[job_name]
        next unless job.is_a?(Hash)
        cond = job["if"].to_s
        unless cond.include?("github.repository == 'fireemu/fireemu'") && cond.include?("github.ref == 'refs/heads/main'")
          errors << "#{job_name}: must guard on repository == 'fireemu/fireemu' and ref == 'refs/heads/main'"
        end
        errors << "#{job_name}: permissions must be #{want_perms}" unless job["permissions"] == want_perms
        effective = job.fetch("cache-mode", workflow["cache-mode"])
        errors << "#{job_name}: cache-mode must be none" unless effective == "none"
        steps = job.fetch("steps", [])
        checkout = steps.find { |step| step["uses"].to_s.start_with?("actions/checkout@") }
        errors << "#{job_name}: checkout must set persist-credentials: false" unless checkout&.dig("with", "persist-credentials") == false
        errors << "#{job_name}: must not use a cache action" if caches?(steps)
        env_val = job["environment"]
        env_name = env_val.is_a?(Hash) ? env_val["name"] : env_val
        if job_name == "triage"
          errors << "triage: must use environment: upstream-watch" unless env_name.to_s == "upstream-watch"
        else
          errors << "#{job_name}: must not use environment: upstream-watch" if env_name.to_s == "upstream-watch"
        end
      end
    end
    errors
  rescue Psych::Exception, KeyError, TypeError, NoMethodError => error
    ["invalid workflow: #{error.message}"]
  end

  def self.check!(root)
    lock = ActionsLockContract.read(root)
    paths = Dir.glob(File.join(root, ".github/workflows/*.{yml,yaml}")).sort
    errors = paths.flat_map do |path|
      violations(File.read(path), name: File.basename(path), lock: lock).map { |error| "#{File.basename(path)}: #{error}" }
    end
    # A workflow outside the lockfile would run its actions' own dependencies at whatever their tags name.
    errors += ActionsLockContract.not_onboarded(lock, paths.map { |path| path.delete_prefix("#{root}/") }).map { |path| "#{File.basename(path)}: not in #{ActionsLockContract::LOCK_PATH} (run gh actions-lock)" }
    raise errors.join("\n") unless errors.empty?
  end
end

if $PROGRAM_NAME == __FILE__
  ActionsSecurityContract.check!(File.expand_path("..", __dir__))
  puts "Actions security contract passed"
end
