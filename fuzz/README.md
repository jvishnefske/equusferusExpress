# Fuzzing equus-express

Coverage-guided fuzz targets ([cargo-fuzz] / libFuzzer) for the text and
bytes the server takes from devices, browsers and its operator. They build
against the `equus_express` library (`src/lib.rs`), which holds the parsers;
the binary uses the same modules. Each target checks properties, not just
"does not crash".

| Target | What it feeds | Oracle |
|---|---|---|
| `senml` | a body of `POST /api/senml` into `senml::parse_json` and `senml::parse_cbor`, then `senml::resolve` | at most one reading per record; every name and unit is a SenML one (RFC 8428 §4.5); values are finite; times are in the accepted range |
| `policy` | an operator's policy TOML into `policy::Policy::parse`, and decisions for devices (also ones named `a/b` and `*`), users, a service and anonymous callers on every action and resources from the input | `glob` agrees with a reference matcher; nothing panics; **security**: with every `[[grant]]` copied into `[[deny]]`, the policy allows nothing to anyone (a deny touches every request a grant covers) |
| `strings` | the same text into `redirect::safe_next`, `config::Cidr::parse`, `otlp::parse_headers` and `b64::decode` | **security**: a sign-in redirect is its input or `/admin`, one leading `/`, never `//` or `/\`, nothing a browser drops; a trusted-proxy block contains its own address and a single address no other; every OTLP header is one the HTTP client takes, its value the percent-decoding of what was written; base64 agrees with re-encoding and reads both alphabets |

## Running

With nightly and `cargo install cargo-fuzz --locked`, from the repository
root:

```sh
cargo +nightly fuzz run policy -- -max_total_time=60 -dict=fuzz/policy.dict
```

The first build takes several minutes (zenoh, rustls, SQLite). Seeds are in
`corpus/<target>/seed-*`; anything else the fuzzer adds there is ignored by
git. A crash lands in `artifacts/<target>/`: reproduce it with
`cargo +nightly fuzz run <target> fuzz/artifacts/<target>/<file>`, fix the
code, and add the input as a unit test.

CI (`.github/workflows/fuzz.yml`) runs each target for 60 s on pull requests
and pushes to main, 600 s daily, and keeps the grown corpus in the Actions
cache.

[cargo-fuzz]: https://rust-fuzz.github.io/book/cargo-fuzz.html
