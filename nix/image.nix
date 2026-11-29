# The OCI image (a docker-archive tarball: `docker load`, `podman load`,
# `skopeo copy docker-archive:...`). It holds the server's closure, CA
# certificates, zoneinfo and two PKCS#11 modules, and nothing else: no
# shell, no package manager. It runs as uid/gid 65532; its only writable
# place is the state directory /var/lib/equus-express (the device registry,
# a tpm2-pkcs11 store), which is a volume.
#
# PKCS#11 modules, for EQUUS_PKCS11_MODULE:
#   /usr/lib/pkcs11/libtpm2_pkcs11.so   a TPM (pass /dev/tpmrm0 through)
#   /usr/lib/pkcs11/libsofthsm2.so      SoftHSM (set SOFTHSM2_CONF)
# An HSM's own module can be mounted and named instead.
{ lib, dockerTools, runCommand, cacert, tzdata, softhsm, tpm2-pkcs11
, equus-express, datever, revision }:
let
  uid = "65532";
  modules = runCommand "equus-pkcs11-modules" { } ''
    mkdir -p $out/usr/lib/pkcs11
    ln -s ${tpm2-pkcs11}/lib/libtpm2_pkcs11.so $out/usr/lib/pkcs11/libtpm2_pkcs11.so
    ln -s ${softhsm}/lib/softhsm/libsofthsm2.so $out/usr/lib/pkcs11/libsofthsm2.so
  '';
  state = "/var/lib/equus-express";
in
dockerTools.buildLayeredImage {
  name = "equus-express";
  tag = datever;
  contents = [ cacert tzdata modules ];
  # Under fakeroot: the state directory belongs to the image's user.
  fakeRootCommands = ''
    mkdir -p .${state} tmp
    chown ${uid}:${uid} .${state}
    chmod 0750 .${state}
    chmod 1777 tmp
  '';
  compressor = "none";
  config = {
    Entrypoint = [ (lib.getExe equus-express) ];
    User = "${uid}:${uid}";
    WorkingDir = state;
    ExposedPorts."8443/tcp" = { };
    Volumes.${state} = { };
    Env = [
      "EQUUS_LISTEN=0.0.0.0:8443"
      "EQUUS_DB=${state}/equus.db"
      "TPM2_PKCS11_STORE=${state}/tpm2-pkcs11"
      "SSL_CERT_FILE=${cacert}/etc/ssl/certs/ca-bundle.crt"
      "TZDIR=${tzdata}/share/zoneinfo"
    ];
    Labels = {
      "org.opencontainers.image.title" = "equus-express";
      "org.opencontainers.image.description" = equus-express.meta.description;
      "org.opencontainers.image.source" = "https://github.com/jvishnefske/equusferusExpress";
      "org.opencontainers.image.revision" = revision;
      "org.opencontainers.image.version" = datever;
      "org.opencontainers.image.licenses" = "MIT";
    };
  };
}
