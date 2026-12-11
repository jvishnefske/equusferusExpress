#!/usr/bin/env bash
# What CI needs beside the Rust toolchain for the token tests and the
# end-to-end run, each at a pinned version: SoftHSM and the Python modules
# from the runner's distribution, and zenohd, Traefik and the OpenTelemetry
# Collector from their releases.
set -euo pipefail
ZENOH=1.10.2
TRAEFIK=3.7.13
OTELCOL=0.151.0

sudo apt-get update
sudo apt-get install -y softhsm2 python3-websockets python3-cryptography unzip
get() { curl --proto '=https' --tlsv1.2 -fsSL --retry 3 "$@"; }
tmp="$(mktemp -d)"
get -o "$tmp/zenoh.zip" "https://github.com/eclipse-zenoh/zenoh/releases/download/$ZENOH/zenoh-$ZENOH-x86_64-unknown-linux-gnu-standalone.zip"
sudo unzip -o -q "$tmp/zenoh.zip" zenohd -d /usr/local/bin
sudo chmod +x /usr/local/bin/zenohd
get "https://github.com/traefik/traefik/releases/download/v$TRAEFIK/traefik_v${TRAEFIK}_linux_amd64.tar.gz" \
  | sudo tar -xz -C /usr/local/bin traefik
get "https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v$OTELCOL/otelcol-contrib_${OTELCOL}_linux_amd64.tar.gz" \
  | sudo tar -xz -C /usr/local/bin otelcol-contrib
rm -rf "$tmp"

# A SoftHSM token for the unit tests that sign with a real PKCS#11 module.
conf="${RUNNER_TEMP:-/tmp}/softhsm2.conf"
mkdir -p "${RUNNER_TEMP:-/tmp}/tokens"
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\n' "${RUNNER_TEMP:-/tmp}" > "$conf"
SOFTHSM2_CONF="$conf" softhsm2-util --init-token --free --label ci --so-pin 5678 --pin 1234
if [[ -n "${GITHUB_ENV:-}" ]]; then
  {
    echo "SOFTHSM2_CONF=$conf"
    echo "EQUUS_TEST_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so"
    echo "EQUUS_TEST_PKCS11_TOKEN=ci"
    echo "EQUUS_TEST_PKCS11_PIN=1234"
  } >> "$GITHUB_ENV"
fi
