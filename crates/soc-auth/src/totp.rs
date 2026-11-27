//! Time-based one-time passwords (RFC 6238) as used by authenticator apps:
//! HMAC-SHA1, 6 digits, 30-second steps, secret shared as base32.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

pub const STEP_SECS: i64 = 30;
pub const DIGITS: u32 = 6;
/// Codes from one step before or after are accepted, for clock drift.
pub const DRIFT_STEPS: i64 = 1;

/// A new random 160-bit secret, base32 encoded (what authenticator apps expect).
pub fn new_secret() -> String {
    base32_encode(&crate::random_bytes::<20>())
}

/// The step a Unix time falls in.
pub fn step(unix_secs: i64) -> i64 {
    unix_secs.div_euclid(STEP_SECS)
}

/// The code for a secret at a step.
pub fn code_at(secret: &[u8], step: i64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&(step as u64).to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    format!(
        "{:0width$}",
        bin % 10u32.pow(DIGITS),
        width = DIGITS as usize
    )
}

/// Checks a code typed by a user. Returns the matched step, which the caller
/// stores so the same code cannot be used twice (`after_step`).
pub fn verify(
    secret_b32: &str,
    code: &str,
    unix_secs: i64,
    after_step: Option<i64>,
) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secret = base32_decode(secret_b32)?;
    let now = step(unix_secs);
    (now - DRIFT_STEPS..=now + DRIFT_STEPS)
        .filter(|s| after_step.is_none_or(|a| *s > a))
        .find(|s| crate::ct_eq(code_at(&secret, *s).as_bytes(), code.as_bytes()))
}

/// `otpauth://` link for authenticator apps (as text or a QR code).
pub fn otpauth_uri(issuer: &str, account: &str, secret_b32: &str) -> String {
    let enc = |s: &str| {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'@' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect::<String>()
    };
    format!(
        "otpauth://totp/{}:{}?secret={secret_b32}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}",
        enc(issuer),
        enc(account),
        enc(issuer)
    )
}

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32 without padding.
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(ALPHABET[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Accepts lower case, spaces and padding, as people type secrets by hand.
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let v = ALPHABET
            .iter()
            .position(|a| *a as char == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push((buf >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238 appendix B, SHA-1, last 6 of the 8-digit values.
        let key = b"12345678901234567890";
        for (t, want) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
        ] {
            assert_eq!(code_at(key, step(t)), want, "t={t}");
        }
    }

    #[test]
    fn base32_round_trip_and_rfc4648() {
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32_decode("mzxw 6ytb oi======").unwrap(), b"foobar");
        assert_eq!(base32_decode("not base32!"), None);
        let s = new_secret();
        assert_eq!(s.len(), 32);
        assert_eq!(base32_decode(&s).unwrap().len(), 20);
    }

    #[test]
    fn verify_accepts_drift_and_blocks_replay() {
        let secret = base32_encode(b"12345678901234567890");
        let t = 1_111_111_109;
        let code = code_at(b"12345678901234567890", step(t));
        let s = verify(&secret, &code, t, None).unwrap();
        assert_eq!(verify(&secret, &code, t + 30, None), Some(s));
        assert_eq!(verify(&secret, &code, t + 90, None), None);
        // Once used, the same step is refused.
        assert_eq!(verify(&secret, &code, t, Some(s)), None);
        assert_eq!(verify(&secret, "12345", t, None), None);
        assert_eq!(verify(&secret, "abcdef", t, None), None);
    }

    #[test]
    fn uri_for_authenticator_apps() {
        let u = otpauth_uri("rust-soc", "alice@example.com", "ABC");
        assert_eq!(
            u,
            "otpauth://totp/rust-soc:alice@example.com?secret=ABC&issuer=rust-soc&algorithm=SHA1&digits=6&period=30"
        );
    }
}
