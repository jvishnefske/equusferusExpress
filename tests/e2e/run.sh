#!/usr/bin/env bash
# End to end on one machine: equus-express on one TLS port with a SoftHSM
# token, a real zenohd, a stand-in rosbridge and a test OIDC provider; then
# tests/e2e/client.py checks every path. Needs: openssl, softhsm2-util and
# its module, python3 with `websockets` and `cryptography`, and zenohd
# (ZENOHD=/path/to/zenohd, else on PATH). With traefik (TRAEFIK=..., else on
# PATH) it also runs the devices through Traefik terminating TLS and
# forwarding their certificates (passTLSClientCert). With the mesh CA tools
# (MW_PKI=/path/to/mw-pki and MWCTL=/path/to/mwctl, from the middleware
# repository) enrolment signs with a CA key on a second SoftHSM token and the
# run verifies the certificate against that CA; without them a stand-in
# script answers as the CA tool.
#
#   tests/e2e/run.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
work="$(mktemp -d)"
pids=()
# shellcheck disable=SC2329  # run by the EXIT trap below
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [[ "${KEEP:-}" == 1 ]]; then echo "kept $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT

module="${SOFTHSM_MODULE:-}"
for m in "$module" /usr/lib/softhsm/libsofthsm2.so /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so /usr/lib64/pkcs11/libsofthsm2.so; do
  [[ -n "$m" && -f "$m" ]] && { module="$m"; break; }
done
[[ -f "$module" ]] || { echo "no SoftHSM module (set SOFTHSM_MODULE)" >&2; exit 2; }
zenohd="${ZENOHD:-$(command -v zenohd || true)}"
[[ -x "$zenohd" ]] || { echo "no zenohd (set ZENOHD)" >&2; exit 2; }
traefik="${TRAEFIK:-$(command -v traefik || true)}"
otelcol="${OTELCOL:-$(command -v otelcol-contrib || true)}"

port=$((20000 + RANDOM % 20000)); idp=$((port + 1)); ros=$((port + 2)); zport=$((port + 3)); tport=$((port + 4)); oport=$((port + 5))

echo "== certificates"
cd "$work"
# Complete enough for strict X.509 checking (Python 3.13+ verifies with
# VERIFY_X509_STRICT): the CA has basicConstraints and keyUsage, and every
# certificate has key identifiers.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=e2e-ca \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" -keyout ca.key -out ca.crt 2>/dev/null
leaf() { # leaf <name> <extensions> [<ca>]
  local name="$1" exts="$2" ca="${3:-ca}"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$name" -keyout "$name.key" -out "$name.csr" 2>/dev/null
  openssl x509 -req -in "$name.csr" -CA "$ca.crt" -CAkey "$ca.key" -CAcreateserial -days 1 -out "$name.crt" \
    -extfile <(printf '%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n' "$exts") 2>/dev/null
}
leaf server "subjectAltName=DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth"
leaf sensor-7 "extendedKeyUsage=clientAuth"
# A certificate from a CA the server does not trust.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=sensor-9 \
  -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=clientAuth" \
  -keyout rogue.key -out rogue.crt 2>/dev/null
# The proxy's own CA and client certificate (EQUUS_PROXY_CA, EQUUS_PROXY_NAMES).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=e2e-proxy-ca \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" -keyout proxy-ca.key -out proxy-ca.crt 2>/dev/null
leaf traefik "extendedKeyUsage=clientAuth" proxy-ca

echo "== token"
mkdir tokens
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' "$work" > softhsm2.conf
export SOFTHSM2_CONF="$work/softhsm2.conf"
softhsm2-util --init-token --free --label equus-e2e --so-pin 5678 --pin 1234 >/dev/null
printf '1234\n' > pin

echo "== console: tokens, requests, the CA tool"
head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > signer.token
head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > metrics.token
# Requests only: a key made here and a CSR for it (no certificate is minted by hand).
for n in console-1 tool-e2e; do
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$n.key" -out "$n.csr" -subj "/CN=$n" 2>/dev/null
done
mv console-1.csr console.csr
pki_env=()
if [[ -x "${MW_PKI:-}" && -x "${MWCTL:-}" ]]; then
  echo "   the real CA tool, its key on a SoftHSM token"
  softhsm2-util --init-token --free --label mesh-ca --so-pin 5678 --pin 4321 >/dev/null
  PKCS11_MODULE="$module" PKCS11_TOKEN=mesh-ca PKCS11_PIN=4321 "$MWCTL" key new --pkcs11 mesh-ca >/dev/null
  mkdir mesh-ca
  PKCS11_MODULE="$module" PKCS11_TOKEN=mesh-ca MW_PKI_PIN=4321 "$MW_PKI" ca --key mesh-ca mesh-ca "e2e mesh CA" >/dev/null
  pki_bin="$MW_PKI"; pki_ca="$work/mesh-ca/ca.crt"
  pki_env=(PKCS11_MODULE="$module" PKCS11_TOKEN=mesh-ca MW_PKI_PIN=4321)
  export E2E_REAL_PKI=1
else
  echo "   a stand-in CA tool (set MW_PKI and MWCTL for the real one)"
  cat > fake-mw-pki <<SH
#!/bin/sh
# client --key K CA CSR CN OUT | server --key K CA CSR OUT SAN...
if [ "\$1" = client ]; then out="\$7"; else out="\$6"; fi
while IFS= read -r line; do printf '%s\n' "\$line"; done < "$work/sensor-7.crt" > "\$out"
SH
  chmod +x fake-mw-pki
  pki_bin="$work/fake-mw-pki"; pki_ca="$work/ca.crt"
fi

echo "== upstreams"
"$zenohd" --listen "tcp/127.0.0.1:$zport" --no-multicast-scouting >zenohd.log 2>&1 & pids+=($!)
python3 -I "$here/rosbridge_stub.py" --port "$ros" --log "$work/rosbridge.log" & pids+=($!)
python3 -I "$here/oidc_provider.py" --port "$idp" & pids+=($!)
touch rosbridge.log
otlp_env=()
if [[ -x "$otelcol" ]]; then
  # A real OpenTelemetry Collector receives the SenML readings (OTLP/HTTP)
  # and writes what it accepted to otlp.jsonl.
  cat > otelcol.yml <<YAML
receivers:
  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:$oport
exporters:
  file:
    path: $work/otlp.jsonl
    flush_interval: 100ms
service:
  telemetry:
    metrics:
      level: none
  pipelines:
    metrics:
      receivers: [otlp]
      exporters: [file]
YAML
  "$otelcol" --config "$work/otelcol.yml" >otelcol.log 2>&1 & pids+=($!)
  otlp_env=(EQUUS_OTLP_ENDPOINT="http://127.0.0.1:$oport")
  export E2E_OTLP_FILE="$work/otlp.jsonl"
fi
sleep 1

echo "== equus-express on :$port"
(cd "$root" && cargo build --quiet && cargo build --quiet --example sim_node)
bin="${CARGO_TARGET_DIR:-$root/target}/debug/equus-express"
env -i PATH="$PATH" HOME="$HOME" SOFTHSM2_CONF="$SOFTHSM2_CONF" RUST_LOG="${RUST_LOG:-info,zenoh=warn}" \
  EQUUS_LISTEN="127.0.0.1:$port" EQUUS_PUBLIC_URL="https://localhost:$port" \
  EQUUS_TLS_CERT="$work/server.crt" EQUUS_TLS_KEY="$work/server.key" EQUUS_CLIENT_CA="$work/ca.crt" \
  EQUUS_PROXY_CA="$work/proxy-ca.crt" EQUUS_PROXY_NAMES=traefik \
  EQUUS_OIDC_ISSUER="http://127.0.0.1:$idp" EQUUS_OIDC_CLIENT_ID=equus-admin EQUUS_OIDC_AUDIENCE=equus \
  EQUUS_OIDC_CLIENT_SECRET=e2e-client-secret \
  EQUUS_DATA_DIR="$work/data" EQUUS_SIGNER_TOKEN_FILE="$work/signer.token" EQUUS_METRICS_TOKEN_FILE="$work/metrics.token" \
  EQUUS_MW_PKI_BIN="$pki_bin" EQUUS_MW_PKI_KEY=mesh-ca EQUUS_MW_PKI_CA="$pki_ca" "${pki_env[@]}" \
  EQUUS_POLICY="$here/policy.toml" EQUUS_DB="$work/equus.db" \
  EQUUS_TARGETS_DIR="$root/deploy/targets" EQUUS_FLEET_SCAN_SECS=2 \
  EQUUS_ZENOH_CONNECT="tcp/127.0.0.1:$zport" EQUUS_ROSBRIDGE_URL="ws://127.0.0.1:$ros" \
  EQUUS_PKCS11_MODULE="$module" EQUUS_PKCS11_TOKEN=equus-e2e EQUUS_PKCS11_PIN_FILE="$work/pin" \
  "${otlp_env[@]}" \
  ${LLVM_PROFILE_FILE:+"LLVM_PROFILE_FILE=$LLVM_PROFILE_FILE"} \
  "$bin" >server.log 2>&1 & pids+=($!)
for _ in $(seq 50); do
  grep -q "connected to zenohd" server.log 2>/dev/null && break
  sleep 0.2
done
grep -q "equus-express up" server.log || { cat server.log; exit 1; }

echo "== two simulated nodes of different hardware"
sim="${CARGO_TARGET_DIR:-$root/target}/debug/examples/sim_node"
"$sim" "tcp/127.0.0.1:$zport" 00000000000000a1 linux-x86_64 10 258048 groups=timers,serve,channels channels=16 >sim-a.log 2>&1 & pids+=($!)
"$sim" "tcp/127.0.0.1:$zport" 00000000000000b2 rp2040 7 32768 board=rp2040-pico groups=gpio,timers imu >sim-b.log 2>&1 & pids+=($!)
for _ in $(seq 50); do
  grep -q " up" sim-a.log 2>/dev/null && grep -q " up" sim-b.log 2>/dev/null && break
  sleep 0.2
done

if [[ -x "$traefik" ]]; then
  echo "== traefik on :$tport (terminates TLS, forwards device certificates)"
  cat > dynamic.yml <<YAML
tls:
  certificates:
    - certFile: $work/server.crt
      keyFile: $work/server.key
  options:
    default:
      clientAuth:
        caFiles: [$work/ca.crt]
        clientAuthType: VerifyClientCertIfGiven
http:
  routers:
    equus:
      rule: "PathPrefix(\`/\`)"
      entryPoints: [websecure]
      tls: {}
      middlewares: [device-cert]
      service: equus
  middlewares:
    device-cert:
      passTLSClientCert:
        pem: true
  services:
    equus:
      loadBalancer:
        serversTransport: equus
        servers:
          - url: "https://localhost:$port"
  serversTransports:
    equus:
      serverName: localhost
      rootCAs: [$work/ca.crt]
      certificates:
        - certFile: $work/traefik.crt
          keyFile: $work/traefik.key
YAML
  "$traefik" --entrypoints.websecure.address="127.0.0.1:$tport" --providers.file.filename="$work/dynamic.yml" \
    --global.checknewversion=false --global.sendanonymoususage=false --log.level=ERROR >traefik.log 2>&1 & pids+=($!)
  for _ in $(seq 50); do
    (exec 3<>"/dev/tcp/127.0.0.1/$tport") 2>/dev/null && break
    sleep 0.2
  done
  export E2E_TRAEFIK_PORT=$tport
else
  echo "== no traefik: skipping the passTLSClientCert checks (set TRAEFIK)"
fi
[[ -x "$otelcol" ]] && echo "== otelcol on :$oport (receives SenML readings over OTLP)" \
  || echo "== no otelcol: checking SenML without the OTLP export (set OTELCOL)"

echo "== checks"
[[ -n "${E2E_HOLD:-}" ]] && { echo "port=$port idp=$idp work=$work"; sleep "$E2E_HOLD"; }
rc=0
E2E_PORT=$port E2E_IDP_PORT=$idp E2E_DIR="$work" python3 -I "$here/client.py" || rc=$?
if [[ $rc -ne 0 ]]; then
  echo "--- server.log"; tail -40 server.log
  [[ -s traefik.log ]] && { echo "--- traefik.log"; tail -20 traefik.log; }
  [[ -s otelcol.log ]] && { echo "--- otelcol.log"; tail -20 otelcol.log; }
fi
if [[ -n "${E2E_REAL_PKI:-}" && -s tool-e2e.crt ]]; then
  # The enrolled certificate is the CA tool's: it verifies against the mesh CA, for the tool's own key.
  openssl verify -CAfile mesh-ca/ca.crt tool-e2e.crt 2>&1 | sed 's/^/  openssl: /'
  openssl verify -CAfile mesh-ca/ca.crt tool-e2e.crt >/dev/null 2>&1 || rc=1
  a="$(openssl x509 -in tool-e2e.crt -noout -pubkey | openssl sha256)"; b="$(openssl pkey -in tool-e2e.key -pubout | openssl sha256)"
  if [[ "$a" == "$b" ]]; then
    echo "  the certificate is for the tool's own key"
  else
    echo "  FAIL the certificate is for another key"; rc=1
  fi
  openssl x509 -in tool-e2e.crt -noout -subject -ext extendedKeyUsage 2>/dev/null | sed 's/^/  openssl: /'
fi
if [[ -s e2e.csr ]]; then
  openssl req -in e2e.csr -noout -verify 2>&1 | sed 's/^/  openssl: /'
fi
exit $rc
