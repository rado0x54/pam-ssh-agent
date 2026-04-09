use ssh_agent_client_rs::{Client, Identity, Result};
use ssh_encoding::Encode;
use ssh_key::{Certificate, PublicKey, Signature};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const WEBAUTHN_SK_ALGO: &[u8] = b"webauthn-sk-ecdsa-sha2-nistp256@openssh.com";
const SK_ALGO: &[u8] = b"sk-ecdsa-sha2-nistp256@openssh.com";

/// A small trait defining the methods of ssh_agent_client_rs::Client to simplify testing.
/// `sign_raw` returns the raw signature blob bytes from the agent response, preserving
/// any extra fields (e.g. WebAuthn origin, clientDataJSON, extensions) that the standard
/// `Signature::decode` would discard.
pub trait SSHAgent {
    fn list_identities(&mut self) -> Result<Vec<Identity<'static>>>;
    fn sign<'a>(&mut self, key: impl Into<Identity<'a>>, data: &[u8]) -> Result<Signature>;
    fn sign_raw<'a>(
        &mut self,
        _key: impl Into<Identity<'a>>,
        _data: &[u8],
    ) -> Result<Vec<u8>> {
        Err(ssh_agent_client_rs::Error::InvalidMessage(
            "sign_raw not supported by this agent".to_string(),
        ))
    }
}

impl SSHAgent for Client {
    fn list_identities(&mut self) -> Result<Vec<Identity<'static>>> {
        self.list_all_identities()
    }
    fn sign<'a>(&mut self, key: impl Into<Identity<'a>>, data: &[u8]) -> Result<Signature> {
        self.sign(key, data)
    }
}

/// An SSH agent client that wraps `ssh_agent_client_rs::Client` and also supports
/// raw signing for WebAuthn SK key verification. It also handles listing identities
/// that use the `webauthn-sk-ecdsa-sha2-nistp256@openssh.com` algorithm by normalizing
/// them to `sk-ecdsa-sha2-nistp256@openssh.com` for parsing.
pub struct AgentClient {
    path: PathBuf,
}

impl AgentClient {
    pub fn connect(path: &Path) -> Result<Self> {
        // Verify connectivity by attempting a connection
        #[cfg(target_family = "unix")]
        {
            let _ = std::os::unix::net::UnixStream::connect(path)?;
        }
        Ok(Self {
            path: path.to_path_buf(),
        })
    }
}

impl SSHAgent for AgentClient {
    fn list_identities(&mut self) -> Result<Vec<Identity<'static>>> {
        raw_list_identities(&self.path)
    }

    fn sign<'a>(&mut self, key: impl Into<Identity<'a>>, data: &[u8]) -> Result<Signature> {
        let mut client = Client::connect(&self.path)?;
        client.sign(key, data)
    }

    fn sign_raw<'a>(
        &mut self,
        key: impl Into<Identity<'a>>,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        raw_agent_sign(&self.path, &key.into(), data)
    }
}

const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

/// List identities from the SSH agent, normalizing any `webauthn-sk-ecdsa-sha2-nistp256`
/// keys to `sk-ecdsa-sha2-nistp256` so the `ssh-key` crate can parse them.
#[cfg(target_family = "unix")]
fn raw_list_identities(path: &Path) -> Result<Vec<Identity<'static>>> {
    let mut stream = std::os::unix::net::UnixStream::connect(path)?;

    // Send REQUEST_IDENTITIES
    let msg = [SSH_AGENTC_REQUEST_IDENTITIES];
    write_u32(msg.len(), &mut stream)?;
    stream.write_all(&msg)?;
    stream.flush()?;

    // Read response
    let response = read_response(&mut stream)?;

    if response[0] == SSH_AGENT_FAILURE {
        return Err(ssh_agent_client_rs::Error::RemoteFailure);
    }
    if response[0] != SSH_AGENT_IDENTITIES_ANSWER {
        return Err(ssh_agent_client_rs::Error::InvalidMessage(format!(
            "Expected IDENTITIES_ANSWER (12), got {}",
            response[0]
        )));
    }

    let body = &response[1..];
    parse_identities(body)
}

fn parse_identities(mut body: &[u8]) -> Result<Vec<Identity<'static>>> {
    let nkeys = read_u32(&mut body)?;
    let mut identities = Vec::with_capacity(nkeys as usize);

    for _ in 0..nkeys {
        let key_blob = read_bytes(&mut body)?;
        let comment = read_string(&mut body)?;

        // Normalize webauthn key blobs
        let key_blob = normalize_key_blob(key_blob);

        // Check if this is a certificate
        let key_type = read_key_type(&key_blob)?;
        if key_type.contains("-cert-") {
            let cert = Certificate::from_bytes(&key_blob)?;
            let encoded = format!("{} {comment}", cert.to_openssh()?);
            let cert_with_comment = Certificate::from_openssh(&encoded)?;
            identities.push(cert_with_comment.into());
        } else {
            let mut pk = PublicKey::from_bytes(&key_blob)?;
            pk.set_comment(comment);
            identities.push(pk.into());
        }
    }

    Ok(identities)
}

/// Normalize a key blob: if it starts with the webauthn-sk-ecdsa algorithm,
/// rewrite it to the canonical sk-ecdsa algorithm.
fn normalize_key_blob(blob: &[u8]) -> Vec<u8> {
    if blob.len() < 4 {
        return blob.to_vec();
    }
    let algo_len = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
    if blob.len() < 4 + algo_len {
        return blob.to_vec();
    }
    let algo = &blob[4..4 + algo_len];
    if algo == WEBAUTHN_SK_ALGO {
        let mut new_blob = Vec::with_capacity(blob.len());
        new_blob.extend(&(SK_ALGO.len() as u32).to_be_bytes());
        new_blob.extend(SK_ALGO);
        new_blob.extend(&blob[4 + algo_len..]);
        new_blob
    } else {
        blob.to_vec()
    }
}

fn read_key_type(blob: &[u8]) -> Result<String> {
    if blob.len() < 4 {
        return Err(invalid_msg("key blob too short"));
    }
    let len = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
    if blob.len() < 4 + len {
        return Err(invalid_msg("key type truncated"));
    }
    String::from_utf8(blob[4..4 + len].to_vec())
        .map_err(|e| invalid_msg(&format!("Invalid key type: {e}")))
}

/// Perform an SSH agent sign request directly via Unix socket, returning the raw
/// signature blob bytes without parsing through `ssh_key::Signature::decode`.
/// This preserves WebAuthn extra fields that would otherwise be discarded.
#[cfg(target_family = "unix")]
fn raw_agent_sign(path: &Path, identity: &Identity, data: &[u8]) -> Result<Vec<u8>> {
    let mut stream = std::os::unix::net::UnixStream::connect(path)?;

    // Build SSH_AGENTC_SIGN_REQUEST message body
    let mut msg = Vec::new();
    msg.push(SSH_AGENTC_SIGN_REQUEST);

    // Encode the identity key blob — for WebAuthn keys that were normalized
    // during list_identities, we need to send back the original webauthn algorithm
    // so the agent recognizes the key. However, the key is stored internally as
    // sk-ecdsa after normalization. The agent should still accept sk-ecdsa for
    // key lookup since it matches on key material.
    match identity {
        Identity::PublicKey(pk) => {
            let key_data = pk.key_data();
            let key_len = key_data
                .encoded_len()
                .map_err(|e| invalid_msg(&format!("Encode error: {e}")))?;
            write_u32(key_len, &mut msg)?;
            key_data
                .encode(&mut msg)
                .map_err(|e| invalid_msg(&format!("Encode error: {e}")))?;
        }
        Identity::Certificate(cert) => {
            let cert_len = cert
                .encoded_len()
                .map_err(|e| invalid_msg(&format!("Encode error: {e}")))?;
            write_u32(cert_len, &mut msg)?;
            cert.encode(&mut msg)
                .map_err(|e| invalid_msg(&format!("Encode error: {e}")))?;
        }
    }

    // Encode data to sign
    write_u32(data.len(), &mut msg)?;
    msg.extend(data);

    // Flags (0 = no special flags)
    write_u32(0, &mut msg)?;

    // Write length-prefixed message
    write_u32(msg.len(), &mut stream)?;
    stream.write_all(&msg)?;
    stream.flush()?;

    // Read response
    let response = read_response(&mut stream)?;

    let msg_type = response[0];
    if msg_type == SSH_AGENT_FAILURE {
        return Err(ssh_agent_client_rs::Error::RemoteFailure);
    }
    if msg_type != SSH_AGENT_SIGN_RESPONSE {
        return Err(invalid_msg(&format!(
            "Expected SIGN_RESPONSE (14), got {msg_type}"
        )));
    }

    // Response body after type byte: string signature_blob
    let mut body = &response[1..];
    let sig_blob = read_bytes(&mut body)?;

    Ok(sig_blob.to_vec())
}

fn read_response(stream: &mut impl Read) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let resp_len = u32::from_be_bytes(len_buf) as usize;
    if resp_len > 1024 * 1024 {
        return Err(invalid_msg("Response too large"));
    }
    let mut response = vec![0u8; resp_len];
    stream.read_exact(&mut response)?;
    Ok(response)
}

fn read_u32(buf: &mut &[u8]) -> Result<u32> {
    if buf.len() < 4 {
        return Err(invalid_msg("Buffer too short for u32"));
    }
    let value = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    *buf = &buf[4..];
    Ok(value)
}

fn read_bytes<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = read_u32(buf)? as usize;
    if buf.len() < len {
        return Err(invalid_msg("Buffer too short for bytes"));
    }
    let data = &buf[..len];
    *buf = &buf[len..];
    Ok(data)
}

fn read_string(buf: &mut &[u8]) -> Result<String> {
    let bytes = read_bytes(buf)?;
    String::from_utf8(bytes.to_vec()).map_err(|e| invalid_msg(&format!("Invalid UTF-8: {e}")))
}

fn write_u32(value: usize, output: &mut impl Write) -> Result<()> {
    let value = u32::try_from(value)
        .map_err(|_| invalid_msg(&format!("Could not encode {value} into u32")))?;
    output.write_all(&value.to_be_bytes())?;
    Ok(())
}

fn invalid_msg(msg: &str) -> ssh_agent_client_rs::Error {
    ssh_agent_client_rs::Error::InvalidMessage(msg.to_string())
}
