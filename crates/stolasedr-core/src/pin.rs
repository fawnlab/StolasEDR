//! PIN that confirms dangerous actions requested through Telegram.
//!
//! Only a salted, iterated SHA-256 hash is stored in the configuration. The
//! PIN is a second factor on top of the Telegram account: someone who takes
//! over the chat still cannot quarantine files or lock accounts without it.

use std::{fmt::Write as _, fs::File, io::Read};

use sha2::{Digest, Sha256};

const ITERATIONS: u32 = 200_000;
const SALT_BYTES: usize = 16;

/// Minimum PIN length accepted by [`hash_pin`].
pub const MIN_PIN_LEN: usize = 6;

#[derive(Debug, thiserror::Error)]
pub enum PinError {
    #[error("PIN must be at least {MIN_PIN_LEN} characters")]
    TooShort,
    #[error("cannot read random bytes: {0}")]
    Random(#[from] std::io::Error),
}

fn derive(salt: &[u8], pin: &str) -> [u8; 32] {
    let mut digest: [u8; 32] = Sha256::new()
        .chain_update(salt)
        .chain_update(pin.as_bytes())
        .finalize()
        .into();
    for _ in 1..ITERATIONS {
        digest = Sha256::new()
            .chain_update(digest)
            .chain_update(salt)
            .finalize()
            .into();
    }
    digest
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Hashes a PIN as `salt$hash` (both hex).
pub fn hash_pin(pin: &str) -> Result<String, PinError> {
    if pin.chars().count() < MIN_PIN_LEN {
        return Err(PinError::TooShort);
    }
    let mut salt = [0u8; SALT_BYTES];
    File::open("/dev/urandom")?.read_exact(&mut salt)?;
    Ok(format!("{}${}", hex(&salt), hex(&derive(&salt, pin))))
}

/// Checks a PIN against a stored `salt$hash`, in constant time.
pub fn verify_pin(pin: &str, stored: &str) -> bool {
    let Some((salt_hex, hash_hex)) = stored.split_once('$') else {
        return false;
    };
    let (Some(salt), Some(expected)) = (unhex(salt_hex), unhex(hash_hex)) else {
        return false;
    };
    let actual = derive(&salt, pin.trim());
    expected.len() == actual.len()
        && expected
            .iter()
            .zip(actual.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_verifies() {
        let stored = hash_pin("482916").unwrap();
        assert!(verify_pin("482916", &stored));
        assert!(!verify_pin("482917", &stored));
        assert!(!verify_pin("482916", "garbage"));
        assert_ne!(hash_pin("482916").unwrap(), stored, "salt must differ");
    }

    #[test]
    fn rejects_short_pins() {
        assert!(matches!(hash_pin("123"), Err(PinError::TooShort)));
    }
}
