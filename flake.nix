{
  description = "Fireemu - a single-binary local Firebase emulator targeting production Firebase behavior";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs =
    {
      self,
      nixpkgs,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # The engine's version header is the only version source; scripts/flake-contract.rb checks its shape.
      versionPrefix = "#define FEMU_VERSION \"";
      versionLine = nixpkgs.lib.findFirst (nixpkgs.lib.hasPrefix versionPrefix)
        (throw "engine/native/services/femu_version.h defines no FEMU_VERSION")
        (nixpkgs.lib.splitString "\n" (builtins.readFile ./engine/native/services/femu_version.h));
      version = nixpkgs.lib.removeSuffix "\"" (nixpkgs.lib.removePrefix versionPrefix versionLine);
    in
    {
      packages = forAllSystems (
        pkgs:
        let
          # Kept in sync with ui/pnpm-lock.yaml by scripts/flake-contract.rb.
          # Refresh with `scripts/update-flake-pnpm-hash.sh` whenever ui/pnpm-lock.yaml changes.
          pnpmLockSha256 = "76702af68c531686c2c91c690e0667c70a140a9bef3cff52931cf580216c0535";

          uiSrc = pkgs.lib.cleanSourceWith {
            src = ./ui;
            filter =
              path: type:
              let
                base = baseNameOf (toString path);
              in
              !(builtins.elem base [
                "node_modules"
                "dist"
                "playwright-report"
                "test-results"
                ".runs"
              ]);
          };

          fireemu-ui = pkgs.stdenv.mkDerivation (finalAttrs: {
            pname = "fireemu-ui";
            inherit version;
            src = uiSrc;

            pnpmDeps = pkgs.fetchPnpmDeps {
              inherit (finalAttrs) pname version src;
              pnpm = pkgs.pnpm_10;
              fetcherVersion = 5;
              hash = "sha256-jHxLXeDDmlGzOKWhH5bMLmroCJdmn56Zzuk1h2ZeSzo=";
            };

            nativeBuildInputs = [
              pkgs.nodejs_24
              pkgs.pnpm_10
              pkgs.pnpmConfigHook
            ];

            buildPhase = ''
              runHook preBuild
              pnpm build
              runHook postBuild
            '';

            installPhase = ''
              runHook preInstall
              mkdir -p $out
              cp -r dist/. $out/
              runHook postInstall
            '';
          });

          fireemu = pkgs.stdenv.mkDerivation {
            pname = "fireemu";
            inherit version;
            # Only what the build reads.
            src = pkgs.lib.fileset.toSource {
              root = ./.;
              fileset = pkgs.lib.fileset.unions [
                ./engine/Makefile
                ./engine/native
                ./engine/scripts/gen-ui-bundle.py
                ./engine/scripts/outlined-symbols.txt
                (pkgs.lib.fileset.fileFilter (file: file.hasExt "c" || file.hasExt "h" || file.hasExt "inc") ./engine/tools)
                ./tools/runner-node
                ./engine/tools/runner-node
                ./engine/tools/runner-python
              ];
            };

            nativeBuildInputs = [ pkgs.python3 ];
            buildInputs = [ pkgs.zlib ];

            enableParallelBuilding = true;

            # The same bundle step as scripts/build-engine.sh, without its zlib download and compiler choice.
            # The Makefile otherwise prefers /usr/bin/clang, and its -Werror would tie the build to one compiler.
            buildPhase = ''
              runHook preBuild
              bundle=engine/native/ui/generated/femu_ui_bundle.c
              python3 engine/scripts/gen-ui-bundle.py ${fireemu-ui} ${self.rev or "0000000000000000000000000000000000000000"} > "$bundle.tmp"
              mv "$bundle.tmp" "$bundle"
              make -C engine -j"$NIX_BUILD_CORES" build/femu_cli \
                FEMU_RELEASE_CLI=1 \
                CC="$CC" \
                CFLAGS="-DFEMU_RELEASE_CLI=1 -std=c11 -O3 -ffp-contract=off -Wall -Wextra"
              runHook postBuild
            '';

            # The daemon looks for its runners beside the binary's directory.
            installPhase = ''
              runHook preInstall
              install -Dm755 engine/build/femu_cli $out/bin/fireemu
              mkdir -p $out/runner-node $out/runner-python
              find tools/runner-node -maxdepth 1 -type f -name '*.mjs' ! -name '*.test.mjs' -exec cp {} $out/runner-node/ \;
              cp engine/tools/runner-node/{femu_runner,femu_isolation,femu_admin_app_check,femu_callable_app_check,femu_callable_app_check_loader,femu_task_deadline,femu_task_identity}.mjs $out/runner-node/
              ln -s ../runner-node $out/bin/runner-node
              cp engine/tools/runner-python/runner.py $out/runner-python/
              cp -r engine/tools/runner-python/fireemu_runner $out/runner-python/
              ln -s ../runner-python $out/bin/runner-python
              runHook postInstall
            '';

            doInstallCheck = true;
            installCheckPhase = ''
              runHook preInstallCheck
              test "$($out/bin/fireemu --version)" = "fireemu ${version}"
              test -f "$out/bin/runner-node/femu_runner.mjs"
              test -f "$out/bin/runner-python/runner.py"
              runHook postInstallCheck
            '';

            meta = with pkgs.lib; {
              description = "Single-binary local Firebase emulator targeting production Firebase behavior";
              homepage = "https://fireemu.github.io/";
              license = licenses.asl20;
              mainProgram = "fireemu";
              platforms = systems;
            };
          };
        in
        {
          inherit fireemu fireemu-ui;
          default = fireemu;
        }
      );

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/bin/fireemu";
        };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.nodejs_24
            pkgs.pnpm_10
            pkgs.python3
            pkgs.zlib
          ];
        };
      });
    };
}
