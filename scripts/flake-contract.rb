#!/usr/bin/env ruby
# frozen_string_literal: true

require "digest"

module FlakeContract
  ROOT = File.expand_path("..", __dir__)
  FLAKE_PATH = "flake.nix"
  UI_LOCK_PATH = "ui/pnpm-lock.yaml"

  module_function

  def validate(flake_text, ui_lock_sha256)
    errors = []

    unless flake_text.include?("builtins.fromTOML (builtins.readFile ./Cargo.toml)")
      errors << "flake.nix must derive its version from ./Cargo.toml via builtins.fromTOML"
    end

    unless flake_text.include?("workspace.package.version")
      errors << "flake.nix must read workspace.package.version from Cargo.toml"
    end

    flake_text.each_line.with_index(1) do |line, lineno|
      stripped = line.strip
      next if stripped.start_with?("#")

      if stripped.match?(/\Aversion\s*=\s*"[^"]+"\s*;/)
        errors << "flake.nix:#{lineno} hard-codes version (#{stripped}); derive it from Cargo.toml instead"
      end
    end

    if (match = flake_text.match(/^\s*pnpmLockSha256\s*=\s*"([0-9a-f]{64})"\s*;/))
      recorded = match[1]
      if recorded != ui_lock_sha256
        errors << "flake.nix pnpmLockSha256 (#{recorded}) does not match ui/pnpm-lock.yaml (#{ui_lock_sha256}); run scripts/update-flake-pnpm-hash.sh to refresh fetchPnpmDeps hash and stamp"
      end
    else
      errors << "flake.nix must declare pnpmLockSha256 = \"<sha256 of ui/pnpm-lock.yaml>\"; so ui/pnpm-lock.yaml changes cannot drift past fetchPnpmDeps"
    end

    unless flake_text.match?(/hash\s*=\s*"sha256-[A-Za-z0-9+\/=]+";/)
      errors << "flake.nix fetchPnpmDeps must pin a non-empty sha256 SRI hash"
    end

    errors
  end

  def validate_repo(root = ROOT)
    flake_path = File.join(root, FLAKE_PATH)
    lock_path = File.join(root, UI_LOCK_PATH)
    return ["missing #{FLAKE_PATH}"] unless File.file?(flake_path)
    return ["missing #{UI_LOCK_PATH}"] unless File.file?(lock_path)

    validate(File.read(flake_path), Digest::SHA256.file(lock_path).hexdigest)
  end
end

if $PROGRAM_NAME == __FILE__
  errors = FlakeContract.validate_repo
  if errors.empty?
    puts "flake contract: ok"
  else
    errors.each { |error| warn "flake contract: #{error}" }
    exit 1
  end
end
