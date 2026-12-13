//! The base64 the key API takes from browsers and scripts.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

/// base64url, padded or not; standard base64 (`+`, `/`) also taken.
pub fn decode(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let s: String = s
        .trim()
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    URL_SAFE_NO_PAD.decode(s)
}
