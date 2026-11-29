{
  description = "equus-express: one TLS port for devices (mTLS) and people (OpenID Connect), and its OCI image";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs = { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAll = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # The image's version and tag: the commit's time (UTC), as
      # YYYY.MM.DD.HHMMSS. It comes from the commit, so the same commit
      # always gets the same tag, and later commits sort after earlier ones.
      # An uncommitted tree has no commit time: it is tagged "dev".
      date = self.lastModifiedDate or null;
      datever =
        if self ? rev && date != null then
          "${builtins.substring 0 4 date}.${builtins.substring 4 2 date}.${builtins.substring 6 2 date}.${builtins.substring 8 6 date}"
        else "dev";
      revision = self.rev or self.dirtyRev or "unknown";
    in
    {
      lib = { inherit datever revision; };

      packages = forAll (pkgs: rec {
        equus-express = pkgs.callPackage ./nix/package.nix { inherit datever; };
        image = pkgs.callPackage ./nix/image.nix { inherit equus-express datever revision; };
        default = equus-express;
      });

      checks = forAll (pkgs: {
        # The package build runs the unit and router tests.
        inherit (self.packages.${pkgs.stdenv.hostPlatform.system}) equus-express image;
      });

      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.equus-express ];
          packages = with pkgs; [
            cargo rustc clippy rustfmt rust-analyzer
            # tests/e2e/run.sh: SoftHSM, openssl, Traefik, otelcol, Python for the
            # test OIDC provider and clients (zenohd: set ZENOHD).
            softhsm openssl traefik opentelemetry-collector-contrib
            (python3.withPackages (p: [ p.websockets p.cryptography ]))
          ];
          SOFTHSM_MODULE = "${pkgs.softhsm}/lib/softhsm/libsofthsm2.so";
        };
      });
    };
}
