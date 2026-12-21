# equus-express: the one-port server (README.md). It terminates TLS itself,
# so put it on the network directly, or behind a TCP/TLS passthrough; a proxy
# that terminates TLS would hide the devices' client certificates.

FROM rust:1.95-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY static ./static
RUN cargo build --release --locked

FROM debian:bookworm-slim
# PKCS#11 modules: tpm2-pkcs11 for a TPM (/usr/lib/<arch>/pkcs11/libtpm2_pkcs11.so)
# and SoftHSM for development (/usr/lib/softhsm/libsofthsm2.so). An HSM's
# own module can be mounted and named by EQUUS_PKCS11_MODULE.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl libtpm2-pkcs11-1 softhsm2 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --create-home --home-dir /var/lib/equus-express equus
COPY --from=build /src/target/release/equus-express /usr/local/bin/equus-express
USER equus
WORKDIR /var/lib/equus-express
ENV EQUUS_LISTEN=0.0.0.0:8443 \
    EQUUS_DB=/var/lib/equus-express/equus.db \
    TPM2_PKCS11_STORE=/var/lib/equus-express/tpm2-pkcs11
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsk https://localhost:8443/health || exit 1
ENTRYPOINT ["/usr/local/bin/equus-express"]
