//! equus-express's parsers and policy, as a library: the parts that read
//! what devices, people and the environment send, kept free of the server
//! so they can be unit-tested and fuzzed alone. The server (`main.rs`) uses
//! them from here.
//!
//! * [`senml`]: SenML packs from devices (JSON and CBOR).
//! * [`policy`] and [`identity`]: the access policy and who it is about.
//! * [`config`] and [`otlp`]: settings from the environment, the OTLP
//!   exporter's among them.
//! * [`redirect`]: where a sign-in may return to.
//! * [`b64`]: the base64 the key API takes.

pub mod b64;
pub mod config;
pub mod identity;
pub mod otlp;
pub mod policy;
pub mod redirect;
pub mod senml;
