//! The small text parsers on the server's edge: the sign-in redirect
//! (`redirect::safe_next`), trusted-proxy blocks (`config::Cidr`), the OTLP
//! exporter's header list (`otlp::parse_headers`) and the key API's base64
//! (`b64::decode`). Every one runs on every input.
//!
//! Oracles:
//! - `safe_next` returns its input or `/admin`; either way one leading `/`,
//!   never `//` or `/\`, nothing a browser would drop, no `://`;
//! - a parsed `Cidr` contains its own address, and a full-length block
//!   contains no other;
//! - every header `parse_headers` returns is one the HTTP client accepts,
//!   and a value written percent-encoded comes back exactly;
//! - `b64::decode` agrees with re-encoding, and decodes what the standard
//!   and URL-safe encoders write.
#![no_main]
#![forbid(unsafe_code)]

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use equus_express::config::Cidr;
use equus_express::{b64, otlp, redirect};
use libfuzzer_sys::fuzz_target;
use std::fmt::Write;
use std::net::IpAddr;

fn check_redirect(s: &str) {
    let out = redirect::safe_next(s);
    assert!(out == s || out == "/admin", "{s:?} -> {out:?}");
    let b = out.as_bytes();
    assert_eq!(b.first(), Some(&b'/'), "{out:?}");
    assert!(!matches!(b.get(1), Some(b'/' | b'\\')), "{out:?}");
    assert!(b.iter().all(|c| c.is_ascii_graphic() && *c != b'\\'), "{out:?}");
    assert!(!out.contains("://"), "{out:?}");
}

fn check_cidr(s: &str, client: Option<IpAddr>) {
    let Ok(c) = Cidr::parse(s) else { return };
    let (a, bits) = match s.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    let addr: IpAddr = a.trim().parse().expect("Cidr::parse took an address the reference does not");
    assert!(c.contains(addr), "{s:?} does not contain its own address");
    let full = match bits {
        None => true,
        Some(b) => b.trim().parse::<u8>().ok() == Some(if addr.is_ipv4() { 32 } else { 128 }),
    };
    if let (true, Some(ip)) = (full, client) {
        let norm = |ip: IpAddr| match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        if c.contains(ip) {
            assert_eq!(norm(ip), norm(addr), "{s:?} contains {ip}");
        }
    }
}

/// Every byte but letters and digits written as `%XX`.
fn percent_encode(raw: &[u8]) -> String {
    let mut out = String::new();
    for &b in raw {
        if b.is_ascii_alphanumeric() {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Reference percent-decoding: `%XX` is that byte, anything else itself.
fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        match (b[i], b.get(i + 1).copied().and_then(hex), b.get(i + 2).copied().and_then(hex)) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            (c, _, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

fn check_headers(s: &str, raw_value: &[u8]) {
    if let Ok(hs) = otlp::parse_headers(s) {
        let pairs: Vec<&str> = s.split(',').map(str::trim).filter(|p| !p.is_empty()).collect();
        assert_eq!(hs.len(), pairs.len(), "{s:?}");
        for ((k, v), pair) in hs.iter().zip(pairs) {
            assert!(http::HeaderName::from_bytes(k.as_bytes()).is_ok(), "header name {k:?}");
            assert!(http::HeaderValue::from_str(v).is_ok(), "{s:?} gave header value {v:?}");
            let (rk, rv) = pair.split_once('=').expect("a pair without '=' was taken");
            assert_eq!(k, rk.trim(), "{s:?}");
            assert_eq!(v.as_bytes(), percent_decode(rv.trim()), "{s:?}: value of {k}");
        }
    }
    // A plain value written percent-encoded comes back exactly as written.
    let plain = raw_value.iter().all(|b| (0x20..0x7f).contains(b)) && raw_value.first() != Some(&b' ') && raw_value.last() != Some(&b' ');
    if plain && !raw_value.is_empty() {
        let line = format!("X-Fuzz={}", percent_encode(raw_value));
        let hs = otlp::parse_headers(&line).unwrap_or_else(|e| panic!("{line:?} refused: {e}"));
        let want = String::from_utf8_lossy(raw_value).into_owned();
        assert_eq!(hs, vec![("X-Fuzz".to_string(), want)], "{line:?}");
    }
}

fn check_b64(s: &str, raw: &[u8]) {
    if let Ok(bytes) = b64::decode(s) {
        let norm: String = s
            .trim()
            .trim_end_matches('=')
            .chars()
            .map(|c| match c {
                '+' => '-',
                '/' => '_',
                c => c,
            })
            .collect();
        assert_eq!(URL_SAFE_NO_PAD.encode(&bytes), norm, "{s:?}");
    }
    assert_eq!(b64::decode(&URL_SAFE_NO_PAD.encode(raw)).ok().as_deref(), Some(raw));
    assert_eq!(b64::decode(&STANDARD.encode(raw)).ok().as_deref(), Some(raw));
}

fuzz_target!(|data: &[u8]| {
    let client = match data.len() {
        n if n >= 16 => Some(IpAddr::from(<[u8; 16]>::try_from(&data[..16]).unwrap_or([0; 16]))),
        n if n >= 4 => Some(IpAddr::from(<[u8; 4]>::try_from(&data[..4]).unwrap_or([0; 4]))),
        _ => None,
    };
    check_b64(std::str::from_utf8(data).unwrap_or(""), data);
    check_headers(std::str::from_utf8(data).unwrap_or(""), data);
    let Ok(s) = std::str::from_utf8(data) else { return };
    check_redirect(s);
    check_cidr(s, client);
});
