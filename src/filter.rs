use crate::cmd;
use crate::environment::get_uid;
use anyhow::Result;
use anyhow::anyhow;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use log::{debug, info};
use ssh_agent_client_rs::Identity;
use ssh_agent_client_rs::Identity::{Certificate, PublicKey};
use ssh_key::AuthorizedKeys;
use ssh_key::public::KeyData;
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::Duration;
use uzers::uid_t;

const WEBAUTHN_SK_ALGO: &str = "webauthn-sk-ecdsa-sha2-nistp256@openssh.com";
const SK_ALGO: &str = "sk-ecdsa-sha2-nistp256@openssh.com";

/// An IdentityFilter can determine if an Identity provided by the ssh-agent is trusted or not
/// by this plugin. It is constructed from files or commands providing regular ssh keys or
/// cert-authority keys.
pub struct IdentityFilter {
    keys: HashSet<KeyData>,
    ca_keys: HashSet<KeyData>,
}

impl IdentityFilter {
    /// Construct a new Identity filter where path is the path to a file in authorized_keys
    /// format, and the ca_keys_file is an optional path to a file containing cert-authority
    /// keys. See README.md for the details on the expected file format.
    pub fn new(
        authorized_keys_file: &Path,
        ca_keys_file: Option<&Path>,
        authorized_keys_command: Option<&str>,
        authorized_keys_command_user: Option<&str>,
        calling_user: &str,
    ) -> Result<Self> {
        let mut identities = Vec::new();
        if authorized_keys_file.exists() {
            identities.extend(from_file(authorized_keys_file, false)?);
        } else if ca_keys_file.is_none() && authorized_keys_command.is_none() {
            info!("No valid keys for authentication, {authorized_keys_file:?} does not exist");
        }

        if let Some(ca_keys_file) = ca_keys_file {
            identities.extend(from_file(ca_keys_file, true)?);
        }

        if let Some(cmd) = authorized_keys_command {
            let user = authorized_keys_command_user.map(get_uid).transpose()?;
            identities.extend(from_command(cmd, user, calling_user)?);
        }
        Self::from(identities)
    }

    pub fn from_authorized_file(authorized_keys_file: &Path) -> Result<Self> {
        Self::new(authorized_keys_file, None, None, None, "")
    }

    fn from(authorized: Vec<Authorized>) -> Result<Self> {
        let mut keys: HashSet<KeyData> = HashSet::new();
        let mut ca_keys: HashSet<KeyData> = HashSet::new();

        for item in authorized {
            match item {
                Authorized::Key(key) => keys.insert(key),
                Authorized::CAKey(ca_key) => ca_keys.insert(ca_key),
            };
        }

        Ok(Self { keys, ca_keys })
    }

    /// Returns true if the provided Identity is a PublicKey and this filter is configured
    /// with the same public key, or if the Identity is a Certificate and this filter is
    /// configured with a matching cert authority key. Please note that for certificates
    /// this is not enough, see auth::validate_cert for more information.
    pub fn filter(&self, identity: &Identity) -> bool {
        match identity {
            PublicKey(key) => {
                if self.keys.contains(key.key_data()) {
                    debug!(
                        "found a matching key: {}",
                        key.fingerprint(Default::default())
                    );
                    return true;
                }
            }
            Certificate(cert) => {
                let ca_key = cert.signature_key();
                if self.ca_keys.contains(ca_key) {
                    debug!(
                        "found a matching cert-authority key: {}",
                        ca_key.fingerprint(Default::default())
                    );
                    return true;
                }
            }
        }
        false
    }
}

enum Authorized {
    Key(KeyData),
    CAKey(KeyData),
}
const MAX_DURATION: Duration = Duration::from_secs(10);

fn from_command(command: &str, uid: Option<uid_t>, arg: &str) -> Result<Vec<Authorized>> {
    debug!("Invoking command '{command} {arg}' to obtain public keys for user {arg}");
    let buf = cmd::run(&[command, arg], MAX_DURATION, uid)?;
    from_str(&buf, &format!("{command}:(output):"), false)
}

fn from_file(filename: &Path, ca_keys: bool) -> Result<Vec<Authorized>> {
    let contents = fs::read_to_string(filename)?;
    from_str(
        &contents,
        filename.to_str().ok_or(anyhow!("invalid filename"))?,
        ca_keys,
    )
}

fn from_str(buf: &str, what: &str, ca_keys: bool) -> Result<Vec<Authorized>> {
    // Pre-process: normalize webauthn-sk-ecdsa keys so the ssh-key crate can parse them
    let normalized = normalize_webauthn_keys(buf);
    let keys: AuthorizedKeys = AuthorizedKeys::new(&normalized);
    let iter = keys.enumerate().filter_map(move |(i, ak)| match ak {
        Ok(entry) => {
            let key_data = entry.public_key().key_data().to_owned();
            if !ca_keys && !entry.config_opts().iter().any(|o| o == "cert-authority") {
                return Some(Authorized::Key(key_data));
            }
            Some(Authorized::CAKey(key_data))
        }
        Err(e) => {
            info!("Failed to parse line {what}:{i}': {e}");
            None
        }
    });
    Ok(iter.collect())
}

/// Rewrite `webauthn-sk-ecdsa-sha2-nistp256@openssh.com` keys to use the canonical
/// `sk-ecdsa-sha2-nistp256@openssh.com` algorithm so the `ssh-key` crate can parse them.
/// The wire format is identical; only the algorithm string differs.
fn normalize_webauthn_keys(buf: &str) -> String {
    buf.lines()
        .map(|line| {
            // Find the webauthn algorithm either at start of line or after options
            if !line.contains(WEBAUTHN_SK_ALGO) {
                return line.to_string();
            }
            match normalize_webauthn_line(line) {
                Ok(normalized) => {
                    debug!("Normalized WebAuthn key: {WEBAUTHN_SK_ALGO} -> {SK_ALGO}");
                    normalized
                }
                Err(e) => {
                    info!("Failed to normalize WebAuthn key line: {e}");
                    line.to_string()
                }
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Normalize a single authorized_keys line containing a webauthn-sk-ecdsa key.
/// Rewrites both the algorithm prefix and the algorithm inside the base64 key blob.
fn normalize_webauthn_line(line: &str) -> Result<String> {
    // Split into parts: [options...] algorithm base64 [comment]
    // The algorithm field contains WEBAUTHN_SK_ALGO
    let parts: Vec<&str> = line.split_whitespace().collect();

    // Find which part is the algorithm
    let algo_idx = parts
        .iter()
        .position(|&p| p == WEBAUTHN_SK_ALGO)
        .ok_or_else(|| anyhow!("webauthn algorithm not found as a distinct field"))?;

    let b64_idx = algo_idx + 1;
    if b64_idx >= parts.len() {
        return Err(anyhow!("No base64 data after algorithm"));
    }

    // Decode the base64 key blob
    let blob = BASE64_STANDARD.decode(parts[b64_idx])?;

    // The blob starts with a length-prefixed algorithm string — replace it
    if blob.len() < 4 {
        return Err(anyhow!("Key blob too short"));
    }
    let algo_len = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
    if blob.len() < 4 + algo_len {
        return Err(anyhow!("Key blob algorithm string truncated"));
    }
    let embedded_algo = std::str::from_utf8(&blob[4..4 + algo_len])?;
    if embedded_algo != WEBAUTHN_SK_ALGO {
        return Err(anyhow!(
            "Embedded algorithm '{embedded_algo}' doesn't match expected '{WEBAUTHN_SK_ALGO}'"
        ));
    }

    // Build new blob with canonical algorithm
    let mut new_blob = Vec::with_capacity(blob.len());
    new_blob.extend(&(SK_ALGO.len() as u32).to_be_bytes());
    new_blob.extend(SK_ALGO.as_bytes());
    new_blob.extend(&blob[4 + algo_len..]); // rest of key data unchanged

    let new_b64 = BASE64_STANDARD.encode(&new_blob);

    // Reconstruct the line with normalized algorithm and blob
    let mut new_parts: Vec<String> = parts.iter().map(|s| s.to_string()).collect();
    new_parts[algo_idx] = SK_ALGO.to_string();
    new_parts[b64_idx] = new_b64;

    Ok(new_parts.join(" "))
}

#[cfg(test)]
mod tests {
    use crate::filter::IdentityFilter;
    use crate::test::{CERT_STR, data};
    use ssh_agent_client_rs::Identity;
    use ssh_key::{Certificate, PublicKey};
    use std::path::Path;

    #[test]
    fn test_read_public_keys() -> anyhow::Result<()> {
        let path = Path::new(data!("authorized_keys"));

        let filter = IdentityFilter::from_authorized_file(path)?;

        // authorized_keys contains the certificate authority key for the CERT_STR cert
        let cert = Certificate::from_openssh(CERT_STR)?;
        let identity: Identity = cert.into();
        assert!(filter.filter(&identity));

        // verify that when using the ca_keys_file parameter, we can use he raw key and don't need
        // the 'cert-authority ' prefix.
        let filter = IdentityFilter::new(
            // an empty file works for our purposes
            Path::new("/dev/null"),
            Some(Path::new(data!("ca_key.pub"))),
            None,
            None,
            "",
        )?;
        assert!(filter.filter(&identity));

        // check that we the fact that the authorized_keys file does not exist if ca_keys_file does
        let filter = IdentityFilter::new(
            // an empty file works for our purposes
            Path::new("/does/not/exist"),
            Some(Path::new(data!("ca_key.pub"))),
            None,
            None,
            "",
        )?;
        assert!(filter.filter(&identity));

        let filter = IdentityFilter::new(
            Path::new("/dev/null"),
            None,
            Some(data!("test.sh")),
            None,
            "user",
        )?;
        let identity: Identity =
            PublicKey::from_openssh(include_str!(data!("id_ed25519.pub")))?.into();
        assert!(filter.filter(&identity));

        // test.sh returns 1 if first arg is not "user"
        let Err(e) = IdentityFilter::new(
            Path::new("/dev/null"),
            None,
            Some(data!("test.sh")),
            None,
            "not_user",
        ) else {
            panic!("test.sh should have failed");
        };
        assert!(format!("{:?}", e).contains("Non-zero exit status"));

        Ok(())
    }

    #[test]
    fn test_webauthn_key_normalization() -> anyhow::Result<()> {
        let path = Path::new(data!("webauthn_localhost.pub"));
        let filter = IdentityFilter::from_authorized_file(path)?;

        // The key should have been normalized from webauthn-sk-ecdsa to sk-ecdsa
        // and parse correctly. Construct the same key with canonical prefix to verify
        // it matches.
        let canonical_key_line = std::fs::read_to_string(path)?;
        assert!(canonical_key_line.contains("webauthn-sk-ecdsa"));

        // The filter should contain the key (normalized to sk-ecdsa internally)
        let normalized_line = super::normalize_webauthn_keys(&canonical_key_line);
        let pk = PublicKey::from_openssh(normalized_line.trim())?;
        let identity: Identity = pk.into();
        assert!(filter.filter(&identity), "Normalized WebAuthn key should match");

        Ok(())
    }
}
