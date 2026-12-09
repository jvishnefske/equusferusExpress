#!/usr/bin/env bash
# End to end on one machine: equus-express on one TLS port with a SoftHSM
# token, a real zenohd, a stand-in rosbridge and a test OIDC provider; then
# tests/e2e/client.py checks every path. Needs: openssl, softhsm2-util and
# its module, python3 with `websockets` and `cryptography`, and zenohd
# (ZENOHD=/path/to/zenohd, else on PATH). With traefik (TRAEFIK=..., else on
# PATH) it also runs the devices through Traefik terminating TLS and
# forwarding their certificates (passTLSClientCert).
#
#   tests/e2e/run.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
work="$(mktemp -d)"
pids=()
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
  local ca="${3:-ca}"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" -keyout "$1.key" -out "$1.csr" 2>/dev/null
  openssl x509 -req -in "$1.csr" -CA "$ca.crt" -CAkey "$ca.key" -CAcreateserial -days 1 -out "$1.crt" \
    -extfile <(printf '%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n' "$2") 2>/dev/null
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
(cd "$root" && cargo build --quiet)
env -i PATH="$PATH" HOME="$HOME" SOFTHSM2_CONF="$SOFTHSM2_CONF" RUST_LOG="${RUST_LOG:-info,zenoh=warn}" \
  EQUUS_LISTEN="127.0.0.1:$port" EQUUS_PUBLIC_URL="https://localhost:$port" \
  EQUUS_TLS_CERT="$work/server.crt" EQUUS_TLS_KEY="$work/server.key" EQUUS_CLIENT_CA="$work/ca.crt" \
  EQUUS_PROXY_CA="$work/proxy-ca.crt" EQUUS_PROXY_NAMES=traefik \
  EQUUS_OIDC_ISSUER="http://127.0.0.1:$idp" EQUUS_OIDC_CLIENT_ID=equus-admin EQUUS_OIDC_AUDIENCE=equus \
  EQUUS_POLICY="$here/policy.toml" EQUUS_DB="$work/equus.db" \
  EQUUS_ZENOH_CONNECT="tcp/127.0.0.1:$zport" EQUUS_ROSBRIDGE_URL="ws://127.0.0.1:$ros" \
  EQUUS_PKCS11_MODULE="$module" EQUUS_PKCS11_TOKEN=equus-e2e EQUUS_PKCS11_PIN_FILE="$work/pin" \
  "${otlp_env[@]}" \
  "$root/target/debug/equus-express" >server.log 2>&1 & pids+=($!)
for _ in $(seq 50); do
  grep -q "connected to zenohd" server.log 2>/dev/null && break
  sleep 0.2
done
grep -q "equus-express up" server.log || { cat server.log; exit 1; }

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
if [[ -s e2e.csr ]]; then
  openssl req -in e2e.csr -noout -verify 2>&1 | sed 's/^/  openssl: /'
fi
exit $rc
