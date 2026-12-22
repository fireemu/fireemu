#!/usr/bin/env ruby
# frozen_string_literal: true

require "digest"
require "minitest/autorun"
require_relative "flake-contract"

class FlakeContractTest < Minitest::Test
  def setup
    @flake = File.read(File.join(FlakeContract::ROOT, FlakeContract::FLAKE_PATH))
    @header = File.read(File.join(FlakeContract::ROOT, FlakeContract::VERSION_PATH))
    @lock_sha = Digest::SHA256.file(File.join(FlakeContract::ROOT, FlakeContract::UI_LOCK_PATH)).hexdigest
  end

  def validate(flake: @flake, lock_sha: @lock_sha, header: @header)
    FlakeContract.validate(flake, lock_sha, header)
  end

  def replaced(text, from, to)
    assert_includes text, from
    text.sub(from, to)
  end

  def assert_error(errors, fragment)
    assert errors.any? { |error| error.include?(fragment) }, "expected #{fragment.inspect}, got: #{errors.inspect}"
  end

  def test_current_repo_passes_contract
    assert_empty validate
    assert_empty FlakeContract.validate_repo
  end

  def test_rejects_hardcoded_version
    assert_error validate(flake: replaced(@flake, "inherit version;", 'version = "0.71.0";')), "hard-codes version"
  end

  def test_rejects_any_stale_pnpm_lock_sha256
    assert_error validate(lock_sha: "0" * 64), "update-flake-pnpm-hash.sh"
    second = "pnpmLockSha256 = \"#{'0' * 64}\";\n"
    assert_error validate(flake: @flake + second), "does not match ui/pnpm-lock.yaml"
  end

  def test_rejects_another_version_source
    mutated = replaced(@flake, "builtins.readFile ./engine/native/services/femu_version.h", '"1.0.0"')
    assert_error validate(flake: mutated), "must derive its version"
    mutated = "#{@flake}\nversion = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;\n"
    assert_error validate(flake: mutated), "uses the Rust build"
  end

  def test_rejects_a_version_header_the_flake_cannot_read
    version = @header[/^#define FEMU_VERSION .*$/]
    ["", "# define FEMU_VERSION \"1.0.0\"", "#define FEMU_VERSION 1.0.0", "#{version} /* x */", "#{version}\n#{version}"].each do |line|
      assert_error validate(header: replaced(@header, version, line)), "must define FEMU_VERSION once"
    end
    assert_empty validate(header: replaced(@header, version, '#define FEMU_VERSION "1.0.0-rc.9"'))
  end

  def test_rejects_downloads_and_host_tools
    assert_error validate(flake: "#{@flake}\ncurl -fsSL https://example.com/zlib.tar.gz\n"), "downloads during the build"
    assert_error validate(flake: "#{@flake}\nscripts/build-engine.sh --out x\n"), "downloads during the build"
    assert_error validate(flake: "#{@flake}\nCC=/usr/bin/clang\n"), "names a host tool"
  end

  def test_requires_the_stdenv_compiler_and_nixpkgs_zlib
    assert_error validate(flake: replaced(@flake, 'CC="$CC"', "")), "stdenv compiler"
    assert_error validate(flake: replaced(@flake, "buildInputs = [ pkgs.zlib ];", "")), "pkgs.zlib"
  end
end
