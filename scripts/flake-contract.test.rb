#!/usr/bin/env ruby
# frozen_string_literal: true

require "digest"
require "minitest/autorun"
require_relative "flake-contract"

class FlakeContractTest < Minitest::Test
  def setup
    @flake = File.read(File.join(FlakeContract::ROOT, FlakeContract::FLAKE_PATH))
    @lock_sha = Digest::SHA256.file(File.join(FlakeContract::ROOT, FlakeContract::UI_LOCK_PATH)).hexdigest
  end

  def test_current_repo_passes_contract
    assert_empty FlakeContract.validate(@flake, @lock_sha)
  end

  def test_rejects_hardcoded_version
    mutated = @flake.sub("inherit version;", 'version = "0.71.0";')
    errors = FlakeContract.validate(mutated, @lock_sha)
    assert errors.any? { |e| e.include?("hard-codes version") }, "expected hardcoded version error, got: #{errors.inspect}"
  end

  def test_rejects_stale_pnpm_lock_sha256
    errors = FlakeContract.validate(@flake, "0" * 64)
    assert errors.any? { |e| e.include?("pnpmLockSha256") && e.include?("update-flake-pnpm-hash.sh") },
           "expected stale pnpmLockSha256 error, got: #{errors.inspect}"
  end

  def test_rejects_missing_cargo_toml_derivation
    mutated = @flake.gsub("builtins.fromTOML (builtins.readFile ./Cargo.toml)", "{}")
    errors = FlakeContract.validate(mutated, @lock_sha)
    assert errors.any? { |e| e.include?("builtins.fromTOML") }, "expected fromTOML error, got: #{errors.inspect}"
  end
end
