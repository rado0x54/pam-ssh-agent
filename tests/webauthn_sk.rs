use anyhow::Result;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::{SigningKey, signature::Signer};
use pam_ssh_agent::filter::IdentityFilter;
use pam_ssh_agent::{SSHAgent, authenticate};
use sha2::{Digest, Sha256};
use ssh_agent_client_rs::Identity;
use ssh_key::public::{KeyData, SkEcdsaSha2NistP256};
use ssh_key::{PublicKey, Signature};

const TEST_KEY_BYTES: [u8; 32] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
    0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
    0x1d, 0x1e, 0x1f, 0x20,
];
const APPLICATION: &str = "https://shellwatch.example.com";

/// A mock SSH agent that simulates a WebAuthn SK ECDSA key.
/// When sign_raw is called, it produces a properly formatted WebAuthn signature
/// as a ShellWatch forwarding agent would.
struct WebAuthnAgent {
    signing_key: SigningKey,
    public_key: PublicKey,
    application: String,
    origin: String,
}

impl WebAuthnAgent {
    fn new() -> Self {
        let signing_key =
            SigningKey::from_bytes(&TEST_KEY_BYTES.into()).expect("Failed to create signing key");
        let public_key = make_webauthn_pubkey(&signing_key);

        WebAuthnAgent {
            signing_key,
            public_key,
            application: APPLICATION.to_string(),
            origin: APPLICATION.to_string(),
        }
    }

    /// Build a WebAuthn-style SSH signature blob from a challenge.
    fn build_webauthn_signature(&self, challenge: &[u8]) -> Vec<u8> {
        let flags: u8 = 0x05; // UP + UV
        let counter: u32 = 42;

        // Build clientDataJSON
        let challenge_b64 = URL_SAFE_NO_PAD.encode(challenge);
        let client_data_json = format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge_b64}","origin":"{}","crossOrigin":false}}"#,
            self.origin
        );

        // Construct signed_data: SHA256(application) || flags || counter || SHA256(clientDataJSON)
        let app_hash = Sha256::digest(self.application.as_bytes());
        let msg_hash = Sha256::digest(client_data_json.as_bytes());

        let mut signed_data = Vec::with_capacity(32 + 1 + 4 + 32);
        signed_data.extend(&app_hash);
        signed_data.push(flags);
        signed_data.extend(&counter.to_be_bytes());
        signed_data.extend(&msg_hash);

        // Sign with ECDSA P-256
        let ecdsa_sig: p256::ecdsa::Signature = self.signing_key.sign(&signed_data);
        let (r, s) = ecdsa_sig.split_bytes();

        // Build the SSH signature blob
        let algo = b"sk-ecdsa-sha2-nistp256@openssh.com";
        let extensions = b"";

        let mut ecdsa_blob = Vec::new();
        // mpint R
        write_ssh_mpint(&mut ecdsa_blob, &r);
        // mpint S
        write_ssh_mpint(&mut ecdsa_blob, &s);

        let mut blob = Vec::new();
        // algorithm string
        write_ssh_string(&mut blob, algo);
        // ecdsa_signature string
        write_ssh_string(&mut blob, &ecdsa_blob);
        // flags byte
        blob.push(flags);
        // counter u32
        blob.extend(&counter.to_be_bytes());
        // origin string
        write_ssh_string(&mut blob, self.origin.as_bytes());
        // clientDataJSON string
        write_ssh_string(&mut blob, client_data_json.as_bytes());
        // extensions string
        write_ssh_string(&mut blob, extensions);

        blob
    }
}

impl SSHAgent for WebAuthnAgent {
    fn list_identities(&mut self) -> ssh_agent_client_rs::Result<Vec<Identity<'static>>> {
        Ok(vec![self.public_key.clone().into()])
    }

    fn sign<'a>(
        &mut self,
        _key: impl Into<Identity<'a>>,
        _data: &[u8],
    ) -> ssh_agent_client_rs::Result<Signature> {
        // WebAuthn keys should use sign_raw, not sign
        Err(ssh_agent_client_rs::Error::RemoteFailure)
    }

    fn sign_raw<'a>(
        &mut self,
        _key: impl Into<Identity<'a>>,
        data: &[u8],
    ) -> ssh_agent_client_rs::Result<Vec<u8>> {
        Ok(self.build_webauthn_signature(data))
    }
}

fn make_webauthn_pubkey(signing_key: &SigningKey) -> PublicKey {
    let verifying_key = signing_key.verifying_key();
    let ec_pub = ssh_key::public::EcdsaPublicKey::from(*verifying_key);
    let nist_p256_pub = match ec_pub {
        ssh_key::public::EcdsaPublicKey::NistP256(p) => p,
        _ => unreachable!(),
    };
    let sk_key = SkEcdsaSha2NistP256::new(nist_p256_pub, APPLICATION);
    let key_data = KeyData::SkEcdsaSha2NistP256(sk_key);
    PublicKey::from(key_data)
}

fn write_pubkey_file(pubkey: &PublicKey) -> Result<std::path::PathBuf> {
    let openssh = pubkey.to_openssh()?;
    let path = std::path::PathBuf::from("tests/data/webauthn_sk_test.pub");
    std::fs::write(&path, &openssh)?;
    Ok(path)
}

#[test]
fn test_webauthn_sk_roundtrip() -> Result<()> {
    let agent = WebAuthnAgent::new();
    let pubkey_path = write_pubkey_file(&agent.public_key)?;

    env_logger::builder()
        .filter_level(log::LevelFilter::Debug)
        .is_test(true)
        .try_init()
        .ok();

    let filter = IdentityFilter::from_authorized_file(&pubkey_path)?;
    assert!(authenticate(&filter, agent, "")?);
    Ok(())
}

#[test]
fn test_webauthn_sk_wrong_challenge() -> Result<()> {
    let agent = WebAuthnAgent::new();
    let pubkey_path = write_pubkey_file(&agent.public_key)?;

    struct BadAgent(WebAuthnAgent);

    impl SSHAgent for BadAgent {
        fn list_identities(&mut self) -> ssh_agent_client_rs::Result<Vec<Identity<'static>>> {
            self.0.list_identities()
        }
        fn sign<'a>(
            &mut self,
            key: impl Into<Identity<'a>>,
            data: &[u8],
        ) -> ssh_agent_client_rs::Result<Signature> {
            self.0.sign(key, data)
        }
        fn sign_raw<'a>(
            &mut self,
            _key: impl Into<Identity<'a>>,
            _data: &[u8],
        ) -> ssh_agent_client_rs::Result<Vec<u8>> {
            // Sign with a wrong challenge embedded in clientDataJSON
            Ok(self.0.build_webauthn_signature(b"wrong-challenge-data-here"))
        }
    }

    let bad_agent = BadAgent(agent);
    let filter = IdentityFilter::from_authorized_file(&pubkey_path)?;

    // Should fail because the challenge in clientDataJSON doesn't match
    let result = authenticate(&filter, bad_agent, "");
    assert!(result.is_err(), "Should fail with mismatched challenge");
    Ok(())
}

fn write_ssh_string(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend(&(data.len() as u32).to_be_bytes());
    buf.extend(data);
}

fn write_ssh_mpint(buf: &mut Vec<u8>, data: &[u8]) {
    // Skip leading zeros
    let data = match data.iter().position(|&b| b != 0) {
        Some(pos) => &data[pos..],
        None => &[0u8],
    };
    // Add leading zero if high bit set (mpint is signed)
    if !data.is_empty() && data[0] & 0x80 != 0 {
        buf.extend(&((data.len() + 1) as u32).to_be_bytes());
        buf.push(0);
    } else {
        buf.extend(&(data.len() as u32).to_be_bytes());
    }
    buf.extend(data);
}
