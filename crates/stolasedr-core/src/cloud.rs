//! Agent side of the cloud protocol (`docs/CLOUD_PROTOCOL.md`): the server
//! identity key, signed requests, enrolment and verification of the feed.
//!
//! The cloud delivers data only (rules, threat lists, audit checks). The
//! feed manifest is signed with an offline Ed25519 key whose public half is
//! compiled in below; nothing else is trusted, not even the TLS connection.

use std::{
    fs,
    io::{self, Read},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::paths;

/// Public key of the feed signing key (Ed25519, 32 bytes, hex). Generated
/// offline with `cloud/tools/sign-feed.mjs keygen`; the private half never
/// touches a server. All zeros means no key is set yet: feeds are refused.
pub const FEED_PUBLIC_KEY_HEX: &str =
    "3d447a0bbf0d1d64ff09dfb758f4fb0c27da1cb45722b5b63080a55d2e8b1239";

const KEY_FILE: &str = "cloud.key";
const TIMEOUT: Duration = Duration::from_secs(30);
/// Largest feed file accepted.
pub const MAX_FEED_FILE: u64 = 32 * 1024 * 1024;
/// Top-level feed directories; anything else in a manifest is refused.
const FEED_DIRS: &[&str] = &["yara", "ioc", "audit"];

#[derive(Debug, thiserror::Error)]
pub enum CloudError {
    #[error("not enrolled: run `stolas enroll <token>`")]
    NotEnrolled,
    #[error("cloud URL is not configured ([cloud] url)")]
    NoUrl,
    #[error("key file: {0}")]
    Key(String),
    #[error("request failed: {0}")]
    Http(String),
    #[error("cloud answered {status}: {body}")]
    Status { status: u16, body: String },
    #[error("feed rejected: {0}")]
    Feed(String),
}

fn key_path() -> PathBuf {
    paths::state_dir().join(KEY_FILE)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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

/// The server's identity: its id in the panel and its private key.
pub struct Identity {
    pub server_id: String,
    key: SigningKey,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("server_id", &self.server_id)
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Loads the key written at enrolment. `None` before enrolment.
    pub fn load(server_id: Option<&str>) -> Option<Self> {
        let server_id = server_id.filter(|s| !s.is_empty())?.to_owned();
        let key = read_key(&key_path()).ok()?;
        Some(Self { server_id, key })
    }

    pub fn public_key_hex(&self) -> String {
        hex(self.key.verifying_key().as_bytes())
    }

    /// Headers for one request: `METHOD\nPATH\nTIME\nhex(sha256(body))`.
    pub fn sign(&self, method: &str, path: &str, body: &[u8], time: i64) -> Vec<(String, String)> {
        let message = signing_message(method, path, body, time);
        let signature = self.key.sign(message.as_bytes());
        vec![
            ("X-Stolas-Server".to_owned(), self.server_id.clone()),
            ("X-Stolas-Time".to_owned(), time.to_string()),
            (
                "X-Stolas-Signature".to_owned(),
                B64.encode(signature.to_bytes()),
            ),
        ]
    }
}

pub fn signing_message(method: &str, path: &str, body: &[u8], time: i64) -> String {
    format!("{method}\n{path}\n{time}\n{}", hex(&Sha256::digest(body)))
}

fn read_key(path: &Path) -> Result<SigningKey, CloudError> {
    let text = fs::read_to_string(path).map_err(|e| CloudError::Key(e.to_string()))?;
    let bytes = unhex(&text).ok_or_else(|| CloudError::Key("not hex".into()))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| CloudError::Key("wrong length".into()))?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Creates a new key pair, replacing an old one. Blocking.
fn generate_key(path: &Path) -> Result<SigningKey, CloudError> {
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| CloudError::Key(format!("no randomness: {e}")))?;
    let key = SigningKey::from_bytes(&seed);
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| CloudError::Key(e.to_string()))?;
    }
    crate::fsutil::write_atomic(path, hex(&seed).as_bytes(), 0o600)
        .map_err(|e| CloudError::Key(e.to_string()))?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(key)
}

fn client() -> Result<reqwest::Client, CloudError> {
    reqwest::Client::builder()
        .timeout(TIMEOUT)
        .user_agent(concat!("stolasedr/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .build()
        .map_err(|e| CloudError::Http(e.to_string()))
}

#[derive(Debug, Serialize)]
struct EnrollRequest<'a> {
    token: &'a str,
    public_key: String,
    hostname: &'a str,
    os: &'a str,
    arch: &'a str,
    agent_version: &'a str,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Enrolled {
    pub server_id: String,
    pub plan: crate::config::Plan,
    #[serde(default)]
    pub watcher_id: Option<String>,
}

/// Registers this server with a one-time token from the panel. A new key
/// pair is created; the private key stays in the state directory.
pub async fn enroll(
    url: &str,
    token: &str,
    hostname: &str,
    os: &str,
) -> Result<Enrolled, CloudError> {
    let path = key_path();
    let key = tokio::task::spawn_blocking(move || generate_key(&path))
        .await
        .map_err(|e| CloudError::Key(e.to_string()))??;
    let request = EnrollRequest {
        token,
        public_key: hex(key.verifying_key().as_bytes()),
        hostname,
        os,
        arch: std::env::consts::ARCH,
        agent_version: env!("CARGO_PKG_VERSION"),
    };
    let response = client()?
        .post(format!("{url}/v1/enroll"))
        .json(&request)
        .send()
        .await
        .map_err(|e| CloudError::Http(e.to_string()))?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        return Err(CloudError::Status {
            status: status.as_u16(),
            body: crate::alert::truncate_chars(&body, 200),
        });
    }
    response
        .json()
        .await
        .map_err(|e| CloudError::Http(e.to_string()))
}

/// A signed request to the cloud. `body` is JSON or empty (GET).
pub async fn request(
    url: &str,
    identity: &Identity,
    method: reqwest::Method,
    path: &str,
    body: Option<Vec<u8>>,
) -> Result<reqwest::Response, CloudError> {
    let body = body.unwrap_or_default();
    let time = chrono::Utc::now().timestamp();
    let mut builder = client()?.request(method.clone(), format!("{url}{path}"));
    for (name, value) in identity.sign(method.as_str(), path, &body, time) {
        builder = builder.header(name, value);
    }
    if !body.is_empty() {
        builder = builder
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body);
    }
    let response = builder
        .send()
        .await
        .map_err(|e| CloudError::Http(e.to_string()))?;
    let status = response.status();
    if status.is_success() {
        Ok(response)
    } else {
        let body = response.text().await.unwrap_or_default();
        Err(CloudError::Status {
            status: status.as_u16(),
            body: crate::alert::truncate_chars(&body, 200),
        })
    }
}

// --- Feed --------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeedFile {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub version: u64,
    pub created: String,
    #[serde(default)]
    pub min_agent: Option<String>,
    pub files: Vec<FeedFile>,
}

/// What `GET /v1/feed/manifest` returns.
#[derive(Debug, Clone, Deserialize)]
pub struct SignedManifest {
    pub manifest: String,
    pub signature: String,
}

pub fn feed_public_key() -> Option<VerifyingKey> {
    let bytes: [u8; 32] = unhex(FEED_PUBLIC_KEY_HEX)?.try_into().ok()?;
    if bytes == [0u8; 32] {
        return None;
    }
    VerifyingKey::from_bytes(&bytes).ok()
}

/// Verifies the signature and the contents of a manifest, and that it is
/// newer than the installed one.
pub fn verify_manifest(
    signed: &SignedManifest,
    key: &VerifyingKey,
    installed: u64,
) -> Result<Manifest, CloudError> {
    let signature = B64
        .decode(signed.signature.trim())
        .ok()
        .and_then(|b| Signature::from_slice(&b).ok())
        .ok_or_else(|| CloudError::Feed("malformed signature".into()))?;
    key.verify(signed.manifest.as_bytes(), &signature)
        .map_err(|_| CloudError::Feed("bad signature".into()))?;
    let manifest: Manifest = serde_json::from_str(&signed.manifest)
        .map_err(|e| CloudError::Feed(format!("manifest: {e}")))?;
    if manifest.version <= installed {
        return Err(CloudError::Feed(format!(
            "version {} is not newer than the installed {installed}",
            manifest.version
        )));
    }
    if let Some(min) = &manifest.min_agent {
        if version_less(env!("CARGO_PKG_VERSION"), min) {
            return Err(CloudError::Feed(format!(
                "needs agent {min} or newer; update StolasEDR"
            )));
        }
    }
    for file in &manifest.files {
        if !valid_feed_name(&file.name) {
            return Err(CloudError::Feed(format!(
                "invalid file name {:?}",
                file.name
            )));
        }
        if file.size > MAX_FEED_FILE || unhex(&file.sha256).map_or(true, |h| h.len() != 32) {
            return Err(CloudError::Feed(format!("invalid entry for {}", file.name)));
        }
    }
    Ok(manifest)
}

/// `yara/x.yar`, `ioc/ip.txt`, `audit/web.toml`: one known directory, one
/// plain file name. No traversal, no hidden files, no subdirectories.
pub fn valid_feed_name(name: &str) -> bool {
    let Some((dir, file)) = name.split_once('/') else {
        return false;
    };
    FEED_DIRS.contains(&dir)
        && !file.is_empty()
        && !file.starts_with('.')
        && file.len() <= 100
        && file
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// Checks downloaded content against its manifest entry.
pub fn verify_file(entry: &FeedFile, data: &[u8]) -> Result<(), CloudError> {
    if data.len() as u64 != entry.size
        || hex(&Sha256::digest(data)) != entry.sha256.to_ascii_lowercase()
    {
        return Err(CloudError::Feed(format!(
            "{} does not match the manifest",
            entry.name
        )));
    }
    Ok(())
}

fn version_less(a: &str, b: &str) -> bool {
    let parse = |v: &str| -> Vec<u64> { v.split('.').map(|p| p.parse().unwrap_or(0)).collect() };
    parse(a) < parse(b)
}

fn panel_name_path() -> PathBuf {
    paths::state_dir().join("panel-name")
}

/// The server's name from the panel, as last received; `None` when the
/// panel has not named it.
pub fn load_panel_name() -> Option<String> {
    fs::read_to_string(panel_name_path())
        .ok()
        .and_then(|t| crate::host::sanitize_name(&t))
}

/// Stores the panel name (or removes it). Kept outside the configuration
/// file so that a rename in the panel never rewrites the admin's config.
pub fn save_panel_name(name: Option<&str>) -> std::io::Result<()> {
    match name {
        Some(name) => {
            let path = panel_name_path();
            let tmp = path.with_extension("tmp");
            fs::write(&tmp, name)?;
            fs::rename(tmp, path)
        }
        None => match fs::remove_file(panel_name_path()) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        },
    }
}

pub fn feed_dir() -> PathBuf {
    paths::state_dir().join("feed")
}

/// Version of the installed feed, 0 when there is none.
pub fn installed_version() -> u64 {
    fs::read_to_string(feed_dir().join("manifest.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<Manifest>(&t).ok())
        .map_or(0, |m| m.version)
}

/// Installs verified files: writes them to a new directory and swaps it in,
/// keeping the previous feed as `feed.old` until the caller confirms the
/// new rules load (`commit_feed`) or puts it back (`rollback_feed`).
/// Blocking.
pub fn install_feed(manifest: &Manifest, files: &[(FeedFile, Vec<u8>)]) -> io::Result<()> {
    let base = feed_dir();
    let staging = base.with_file_name("feed.new");
    let old = base.with_file_name("feed.old");
    let _ = fs::remove_dir_all(&staging);
    for (entry, data) in files {
        let path = staging.join(&entry.name);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        crate::fsutil::write_atomic(&path, data, 0o644)?;
    }
    let text = serde_json::to_string_pretty(manifest).map_err(io::Error::other)?;
    fs::create_dir_all(&staging)?;
    crate::fsutil::write_atomic(&staging.join("manifest.json"), text.as_bytes(), 0o644)?;
    let _ = fs::remove_dir_all(&old);
    if base.exists() {
        fs::rename(&base, &old)?;
    }
    fs::rename(&staging, &base)
}

pub fn commit_feed() {
    let _ = fs::remove_dir_all(feed_dir().with_file_name("feed.old"));
}

pub fn rollback_feed() -> io::Result<()> {
    let base = feed_dir();
    let old = base.with_file_name("feed.old");
    if old.exists() {
        let _ = fs::remove_dir_all(&base);
        fs::rename(&old, &base)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed(key: &SigningKey, manifest: &Manifest) -> SignedManifest {
        let text = serde_json::to_string(manifest).unwrap();
        SignedManifest {
            signature: B64.encode(key.sign(text.as_bytes()).to_bytes()),
            manifest: text,
        }
    }

    fn manifest(version: u64, name: &str) -> Manifest {
        Manifest {
            version,
            created: "2026-12-02T10:00:00Z".into(),
            min_agent: None,
            files: vec![FeedFile {
                name: name.into(),
                sha256: hex(&Sha256::digest(b"rule")),
                size: 4,
            }],
        }
    }

    #[test]
    fn accepts_only_signed_newer_manifests() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let public = key.verifying_key();
        let good = signed(&key, &manifest(5, "yara/web.yar"));
        assert_eq!(verify_manifest(&good, &public, 4).unwrap().version, 5);
        // Rollback and replay are refused.
        assert!(verify_manifest(&good, &public, 5).is_err());
        // Tampering breaks the signature.
        let mut tampered = good.clone();
        tampered.manifest = tampered.manifest.replace("\"version\":5", "\"version\":9");
        assert!(verify_manifest(&tampered, &public, 4).is_err());
        // Another key is not trusted.
        let other = SigningKey::from_bytes(&[8u8; 32]);
        assert!(
            verify_manifest(&signed(&other, &manifest(5, "yara/web.yar")), &public, 4).is_err()
        );
        // Paths outside the feed directories are refused even when signed.
        for bad in [
            "../etc/passwd",
            "yara/../../x",
            "bin/x",
            "yara/.hidden",
            "yara/a/b.yar",
            "yara/",
        ] {
            assert!(
                verify_manifest(&signed(&key, &manifest(5, bad)), &public, 4).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn checks_file_hashes() {
        let entry = &manifest(1, "ioc/ip.txt").files[0];
        assert!(verify_file(entry, b"rule").is_ok());
        assert!(verify_file(entry, b"rulx").is_err());
        assert!(verify_file(entry, b"rules").is_err());
    }

    #[test]
    fn request_signature_verifies() {
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let identity = Identity {
            server_id: "srv_1".into(),
            key: key.clone(),
        };
        let headers = identity.sign("POST", "/v1/heartbeat", b"{}", 1_700_000_000);
        let sig = &headers
            .iter()
            .find(|(n, _)| n == "X-Stolas-Signature")
            .unwrap()
            .1;
        let sig = Signature::from_slice(&B64.decode(sig).unwrap()).unwrap();
        let message = signing_message("POST", "/v1/heartbeat", b"{}", 1_700_000_000);
        assert!(key.verifying_key().verify(message.as_bytes(), &sig).is_ok());
        assert!(
            message.ends_with("44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a")
        );
    }

    #[test]
    fn compares_versions() {
        assert!(version_less("0.3.0", "0.4.0"));
        assert!(version_less("0.9.0", "0.10.0"));
        assert!(!version_less("1.0.0", "0.10.0"));
        assert!(!version_less("0.4.0", "0.4.0"));
    }

    /// Checks a feed built by `cloud/tools/sign-feed.mjs` against this code.
    /// Runs only when STOLAS_FEED_DIR (the feed dir with out/) and
    /// STOLAS_FEED_KEY (public key hex) are set.
    #[test]
    fn external_signed_feed_verifies() {
        let (Ok(dir), Ok(key)) = (
            std::env::var("STOLAS_FEED_DIR"),
            std::env::var("STOLAS_FEED_KEY"),
        ) else {
            return;
        };
        let dir = Path::new(&dir);
        let bytes: [u8; 32] = unhex(&key).unwrap().try_into().unwrap();
        let key = VerifyingKey::from_bytes(&bytes).unwrap();
        let signed = SignedManifest {
            manifest: std::fs::read_to_string(dir.join("out/manifest.json")).unwrap(),
            signature: std::fs::read_to_string(dir.join("out/manifest.sig")).unwrap(),
        };
        let manifest = verify_manifest(&signed, &key, 0).unwrap();
        for file in &manifest.files {
            verify_file(file, &std::fs::read(dir.join(&file.name)).unwrap()).unwrap();
        }
        let mut tampered = signed.clone();
        tampered.manifest = tampered
            .manifest
            .replacen("\"version\":", "\"version\":9", 1);
        assert!(verify_manifest(&tampered, &key, 0).is_err());
        println!(
            "feed v{} verified, {} files",
            manifest.version,
            manifest.files.len()
        );
    }
}
