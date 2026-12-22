#!/usr/bin/env ruby
# frozen_string_literal: true

require "digest"

module FlakeContract
  ROOT = File.expand_path("..", __dir__)
  FLAKE_PATH = "flake.nix"
  UI_LOCK_PATH = "ui/pnpm-lock.yaml"
  VERSION_PATH = "engine/native/services/femu_version.h"
  # What the offline C11 build must not depend on.
  FORBIDDEN = {
    /Cargo\.(?:toml|lock)|\brust(?:Platform|-bin|-overlay)\b/ => "uses the Rust build; the engine is built from engine/ alone",
    /\bcurl\b|build-engine\.sh/ => "downloads during the build; the Nix sandbox has no network",
    %r{/usr/bin/} => "names a host tool; use the compiler and tools of nixpkgs"
  }.freeze

  module_function

  def validate(flake_text, ui_lock_sha256, version_header)
    errors = []

    unless flake_text.include?("builtins.readFile ./#{VERSION_PATH}")
      errors << "flake.nix must derive its version from ./#{VERSION_PATH} via builtins.readFile"
    end

    # flake.nix takes the first line with this prefix, so there must be one line, of exactly this shape.
    defines = version_header.lines.grep(/\A\s*#\s*define\s+FEMU_VERSION\b/)
    unless defines.size == 1 && defines.first.match?(/\A#define FEMU_VERSION "\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?"\n?\z/)
      errors << "#{VERSION_PATH} must define FEMU_VERSION once, on a line of the form #define FEMU_VERSION \"1.2.3\""
    end

    flake_text.each_line.with_index(1) do |line, lineno|
      stripped = line.strip
      next if stripped.start_with?("#")

      if stripped.match?(/\Aversion\s*=\s*"[^"]+"\s*;/)
        errors << "flake.nix:#{lineno} hard-codes version (#{stripped}); derive it from #{VERSION_PATH} instead"
      end
      FORBIDDEN.each { |pattern, reason| errors << "flake.nix:#{lineno} #{reason}" if stripped.match?(pattern) }
    end

    # The Makefile prefers /usr/bin/clang unless a compiler is given.
    errors << "flake.nix must build the engine with the stdenv compiler (CC=\"$CC\")" unless flake_text.include?('CC="$CC"')
    errors << "flake.nix must link the engine with pkgs.zlib" unless flake_text.match?(/buildInputs\s*=\s*\[[^\]]*\bpkgs\.zlib\b/)

    stamps = flake_text.scan(/^\s*pnpmLockSha256\s*=\s*"([0-9a-f]{64})"\s*;/).flatten
    if stamps.empty?
      errors << "flake.nix must declare pnpmLockSha256 = \"<sha256 of ui/pnpm-lock.yaml>\"; so ui/pnpm-lock.yaml changes cannot drift past fetchPnpmDeps"
    end
    stamps.reject { |recorded| recorded == ui_lock_sha256 }.each do |recorded|
      errors << "flake.nix pnpmLockSha256 (#{recorded}) does not match ui/pnpm-lock.yaml (#{ui_lock_sha256}); run scripts/update-flake-pnpm-hash.sh to refresh fetchPnpmDeps hash and stamp"
    end

    unless flake_text.match?(/hash\s*=\s*"sha256-[A-Za-z0-9+\/=]+";/)
      errors << "flake.nix fetchPnpmDeps must pin a non-empty sha256 SRI hash"
    end

    errors
  end

  def validate_repo(root = ROOT)
    paths = [FLAKE_PATH, UI_LOCK_PATH, VERSION_PATH]
    missing = paths.reject { |path| File.file?(File.join(root, path)) }
    return missing.map { |path| "missing #{path}" } unless missing.empty?

    flake, lock, header = paths.map { |path| File.join(root, path) }
    validate(File.read(flake), Digest::SHA256.file(lock).hexdigest, File.read(header))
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
