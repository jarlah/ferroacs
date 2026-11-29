{
  description = "ferroacs: TR-069 (CWMP) + TR-369 (USP) Auto Configuration Server";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = {
    self,
    nixpkgs,
    rust-overlay,
  }: let
    forAllSystems = nixpkgs.lib.genAttrs [
      "x86_64-linux"
      "aarch64-linux"
      "x86_64-darwin"
      "aarch64-darwin"
    ];

    nixpkgsFor = system:
      import nixpkgs {
        inherit system;
        overlays = [(import rust-overlay)];
        # TimescaleDB Community Edition (continuous aggregates, retention
        # policies) is TSL-licensed, which nixpkgs classes as unfree. Allow
        # exactly that package; see design/adr/0002-timescaledb-tsl.md.
        config.allowUnfreePredicate = pkg: builtins.elem (nixpkgs.lib.getName pkg) ["timescaledb"];
      };
  in {
    # Independent clients for the interop suite (`just interop`, ADR-0015).
    packages = forAllSystems (system: let
      pkgs = nixpkgsFor system;
    in {
      obuspa = pkgs.callPackage ./nix/obuspa.nix {};
      simulatr69 = pkgs.callPackage ./nix/simulatr69.nix {};
    });

    devShells = forAllSystems (system: let
      pkgs = nixpkgsFor system;
      rustToolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
      postgres = pkgs.postgresql_17.withPackages (p: [p.timescaledb]);
    in {
      default = pkgs.mkShell {
        buildInputs = with pkgs; [
          git
          git-cliff
          rustToolchain
          cargo-leptos
          sqlx-cli
          cargo-nextest
          cargo-llvm-cov
          cargo-deny
          just
          postgres
          mosquitto
          protobuf
          pkg-config
          openssl
          jq
          dart-sass
          binaryen
          # Must match the wasm-bindgen crate version in Cargo.lock (pinned in ferroacs-ui).
          wasm-bindgen-cli_0_2_130
        ];

        shellHook = ''
          export PGDATA="$PWD/.pgdata"
          export PGHOST="$PWD/.pgdata"
          export PGPORT="''${PGPORT:-5433}"
          export PGUSER="ferroacs"
          export PGDATABASE="ferroacs"
          export DATABASE_URL="postgres://ferroacs:ferroacs@localhost:$PGPORT/ferroacs"
          export SQLX_OFFLINE="''${SQLX_OFFLINE:-false}"
          export LANG=en_US.UTF-8
        '';
      };
    });
  };
}
