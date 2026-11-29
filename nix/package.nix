# The server, built by cargo from Cargo.lock; its unit and router tests run
# in the build. The middleware dependency is a git revision, pinned below by
# the hash of its source (update it when Cargo.lock moves to another rev).
{ lib, rustPlatform, datever }:
rustPlatform.buildRustPackage {
  pname = "equus-express";
  version = datever;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [ ../Cargo.toml ../Cargo.lock ../src ../static ];
  };

  cargoLock = {
    lockFile = ../Cargo.lock;
    outputHashes = {
      "middleware-26.11.21" = "sha256-sb2ehxujGKFU/8jA7YxtmlDsi+Cik52oOpC3BW7MbVU=";
    };
  };

  doCheck = true;

  meta = {
    description = "One TLS port for devices (mTLS) and people (OpenID Connect)";
    license = lib.licenses.mit;
    mainProgram = "equus-express";
    platforms = lib.platforms.linux;
  };
}
