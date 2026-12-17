//! Signed releases of the agent.
//!
//! A release publishes `stolasedr-<version>-<arch>.tar.gz` archives, a
//! `SHA256SUMS` file listing them, and `SHA256SUMS.sig`: an ECDSA P-256
//! (SHA-256, DER) signature of `SHA256SUMS` made offline by the project
//! owner. The same signature is checked by the installer (`openssl dgst
//! -verify`, available on every supported distribution) and by the agent's
//! self-update (here), so both trust exactly one key, compiled in below.
//!
//! The release build machine (CI) never holds the key: it only creates a
//! draft release; it is published after it is signed. See `docs/RELEASING.md`.

use std::fmt;

use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use serde::{Deserialize, Serialize};

/// Release signing public key: the uncompressed P-256 point (65 bytes, hex,
/// starting with `04`). All zeros means no key is set yet: updates are
/// refused.
pub const RELEASE_PUBLIC_KEY_HEX: &str =
    "040c1bd1f775938c586265416c06b13491022c624606aa023628ad79f4716c4bd63b0f20128b476271ab88c8ca00068d9e7973b82ac0527b739ffc5ef9c660c722";

/// Upper bound for `SHA256SUMS` and its signature: they are a few lines.
pub const MAX_SUMS_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl Version {
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.trim().trim_start_matches('v').split('.');
        let version = Version {
            major: parts.next()?.parse().ok()?,
            minor: parts.next()?.parse().ok()?,
            patch: parts.next()?.parse().ok()?,
        };
        parts.next().is_none().then_some(version)
    }

    /// The version of this build.
    pub fn current() -> Self {
        Self::parse(env!("CARGO_PKG_VERSION")).expect("crate version is x.y.z")
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// One archive of a verified release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub version: Version,
    pub file: String,
    pub sha256: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReleaseError {
    NoKey,
    BadSignature,
    /// Signed, but lists no archive for this architecture.
    NoAsset,
}

impl fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ReleaseError::NoKey => "no release signing key is built into this agent",
            ReleaseError::BadSignature => "release signature is invalid",
            ReleaseError::NoAsset => "release has no archive for this architecture",
        })
    }
}

impl std::error::Error for ReleaseError {}

/// Archive architecture name of this build (`uname -m` style).
pub fn arch() -> &'static str {
    std::env::consts::ARCH
}

/// Verifies `SHA256SUMS` against its signature with the compiled-in key and
/// returns the archive for `arch`.
pub fn verify(sums: &[u8], signature: &[u8], arch: &str) -> Result<Asset, ReleaseError> {
    verify_with(RELEASE_PUBLIC_KEY_HEX, sums, signature, arch)
}

fn verify_with(
    key_hex: &str,
    sums: &[u8],
    signature: &[u8],
    arch: &str,
) -> Result<Asset, ReleaseError> {
    let key = unhex(key_hex).ok_or(ReleaseError::NoKey)?;
    if key.len() != 65 || key.iter().all(|&b| b == 0) {
        return Err(ReleaseError::NoKey);
    }
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &key)
        .verify(sums, signature)
        .map_err(|_| ReleaseError::BadSignature)?;
    let text = std::str::from_utf8(sums).map_err(|_| ReleaseError::BadSignature)?;
    find_asset(text, arch).ok_or(ReleaseError::NoAsset)
}

/// Finds `stolasedr-<version>-<arch>.tar.gz` in `sha256sum` output.
fn find_asset(sums: &str, arch: &str) -> Option<Asset> {
    let suffix = format!("-{arch}.tar.gz");
    sums.lines().find_map(|line| {
        let (hash, file) = line.split_once(char::is_whitespace)?;
        // sha256sum marks binary mode with '*'.
        let file = file.trim().trim_start_matches('*');
        let version = file.strip_prefix("stolasedr-")?.strip_suffix(&suffix)?;
        let version = Version::parse(version)?;
        let hash = hash.to_ascii_lowercase();
        (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())).then(|| Asset {
            version,
            file: file.to_owned(),
            sha256: hash,
        })
    })
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P-256 public key: 65 bytes, uncompressed (`04`), a point on the curve
    /// (checked by a key agreement, which rejects invalid points).
    fn p256_key_problem(hex: &str) -> Option<String> {
        use ring::{agreement, rand::SystemRandom};
        let Some(bytes) = unhex(hex) else {
            return Some("not hex".to_owned());
        };
        if bytes.len() != 65 {
            return Some(format!("{} bytes, expected 65", bytes.len()));
        }
        if bytes[0] != 0x04 {
            return Some("does not start with 04 (all zeros = placeholder)".to_owned());
        }
        let private =
            agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &SystemRandom::new())
                .expect("random key");
        let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &bytes);
        agreement::agree_ephemeral(private, &peer, |_| ())
            .err()
            .map(|_| "not a point on P-256 (all zeros = placeholder)".to_owned())
    }

    /// Ed25519 public key: 32 bytes, not the all-zero placeholder.
    fn ed25519_key_problem(hex: &str) -> Option<String> {
        match unhex(hex) {
            None => Some("not hex".to_owned()),
            Some(b) if b.len() != 32 => Some(format!("{} bytes, expected 32", b.len())),
            Some(b) if b.iter().all(|&x| x == 0) => Some("all zeros (placeholder)".to_owned()),
            Some(_) => None,
        }
    }

    /// Release workflow only (`cargo test -- --ignored keys_are_set`): a
    /// release must never ship with placeholder keys, or neither updates nor
    /// the rule feed would ever be accepted.
    #[test]
    #[ignore = "release builds only; fails until the real public keys are in"]
    fn keys_are_set() {
        let mut problems = Vec::new();
        if let Some(p) = p256_key_problem(RELEASE_PUBLIC_KEY_HEX) {
            problems.push(format!("RELEASE_PUBLIC_KEY_HEX (release.rs): {p}"));
        }
        if let Some(p) = ed25519_key_problem(crate::cloud::FEED_PUBLIC_KEY_HEX) {
            problems.push(format!("FEED_PUBLIC_KEY_HEX (cloud.rs): {p}"));
        }
        assert!(
            problems.is_empty(),
            "{}",
            problems.join(
                "
"
            )
        );
    }

    #[test]
    fn key_checks_tell_real_keys_from_placeholders() {
        assert_eq!(p256_key_problem(TEST_KEY), None);
        assert!(p256_key_problem(&"0".repeat(130)).is_some());
        assert!(p256_key_problem(&format!("04{}", "1".repeat(128))).is_some());
        assert!(p256_key_problem(&TEST_KEY[2..]).is_some());
        assert!(ed25519_key_problem(&"0".repeat(64)).is_some());
        assert!(ed25519_key_problem(&"ab".repeat(32)).is_none());
        assert!(ed25519_key_problem("abc").is_some());
    }

    // Throwaway key made with
    // `openssl ecparam -genkey -name prime256v1` for this test only.
    const TEST_KEY: &str = "0451791ecd42fd0fd05be7f5bb5da4c5af25174827a0c92f5b7ebf3dc176e4db1a8288404bfda80630cccd5f734873db5a04244f49a85beea0783af4904592708d";
    const SUMS: &[u8] = b"aaaa  stolasedr-9.9.9-x86_64.tar.gz\n";
    // `openssl dgst -sha256 -sign test.key -out SUMS.sig SUMS`
    const SIG: &str = "3046022100e62ec989cedfbbf98eb89960413370100efbb9df178acd5a3fa7a18a529c8b9e022100c86046dcb71e580329a87d2283b452180ec8b2d72876f93bf5a129346d8f6413";

    #[test]
    fn openssl_signature_is_accepted() {
        let sig = unhex(SIG).unwrap();
        // The test SUMS line has a short hash, so no asset is found, but the
        // signature itself verifies.
        assert_eq!(
            verify_with(TEST_KEY, SUMS, &sig, "x86_64"),
            Err(ReleaseError::NoAsset)
        );
        let mut forged = SUMS.to_vec();
        forged[0] = b'b';
        assert_eq!(
            verify_with(TEST_KEY, &forged, &sig, "x86_64"),
            Err(ReleaseError::BadSignature)
        );
    }

    #[test]
    fn unset_key_refuses_everything() {
        assert_eq!(
            verify_with(&"0".repeat(130), SUMS, b"x", "x86_64"),
            Err(ReleaseError::NoKey)
        );
    }

    #[test]
    fn built_in_key_rejects_a_bad_signature() {
        assert_eq!(
            verify(SUMS, b"not a signature", "x86_64"),
            Err(ReleaseError::BadSignature)
        );
    }

    #[test]
    fn finds_the_archive_for_an_architecture() {
        let hash = "ab".repeat(32);
        let sums = format!(
            "{hash}  stolasedr-0.5.0-aarch64.tar.gz\n{hash} *stolasedr-0.5.0-x86_64.tar.gz\n{hash}  get.sh\n"
        );
        let asset = find_asset(&sums, "x86_64").unwrap();
        assert_eq!(asset.version, Version::parse("0.5.0").unwrap());
        assert_eq!(asset.file, "stolasedr-0.5.0-x86_64.tar.gz");
        assert!(find_asset(&sums, "riscv64").is_none());
    }

    #[test]
    fn versions_compare_numerically() {
        let v = |s| Version::parse(s).unwrap();
        assert!(v("0.10.0") > v("0.9.9"));
        assert!(v("v1.0.0") > v("0.99.99"));
        assert!(Version::parse("1.0").is_none());
        assert!(Version::parse("1.0.0-rc1").is_none());
        assert_eq!(Version::current().to_string(), env!("CARGO_PKG_VERSION"));
    }
}
