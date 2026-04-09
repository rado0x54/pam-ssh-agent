use ssh_agent_client_rs::{Client, Identity, Result};
use ssh_encoding::Encode;
use ssh_key::Signature;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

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
/// raw signing for WebAuthn SK key verification.
pub struct AgentClient {
    client: Client,
    path: PathBuf,
}

impl AgentClient {
    pub fn connect(path: &Path) -> Result<Self> {
        let client = Client::connect(path)?;
        Ok(Self {
            client,
            path: path.to_path_buf(),
        })
    }
}

impl SSHAgent for AgentClient {
    fn list_identities(&mut self) -> Result<Vec<Identity<'static>>> {
        self.client.list_all_identities()
    }

    fn sign<'a>(&mut self, key: impl Into<Identity<'a>>, data: &[u8]) -> Result<Signature> {
        self.client.sign(key, data)
    }

    fn sign_raw<'a>(
        &mut self,
        key: impl Into<Identity<'a>>,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        raw_agent_sign(&self.path, &key.into(), data)
    }
}

const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

/// Perform an SSH agent sign request directly via Unix socket, returning the raw
/// signature blob bytes without parsing through `ssh_key::Signature::decode`.
/// This preserves WebAuthn extra fields that would otherwise be discarded.
#[cfg(target_family = "unix")]
fn raw_agent_sign(path: &Path, identity: &Identity, data: &[u8]) -> Result<Vec<u8>> {
    let mut stream = std::os::unix::net::UnixStream::connect(path)?;

    // Build SSH_AGENTC_SIGN_REQUEST message body
    let mut msg = Vec::new();
    msg.push(SSH_AGENTC_SIGN_REQUEST);

    match identity {
        Identity::PublicKey(pk) => {
            let key_data = pk.key_data();
            let key_len = key_data
                .encoded_len()
                .map_err(|e| ssh_agent_client_rs::Error::InvalidMessage(format!("Encode error: {e}")))?;
            write_u32(key_len, &mut msg)?;
            key_data
                .encode(&mut msg)
                .map_err(|e| ssh_agent_client_rs::Error::InvalidMessage(format!("Encode error: {e}")))?;
        }
        Identity::Certificate(cert) => {
            let cert_len = cert
                .encoded_len()
                .map_err(|e| ssh_agent_client_rs::Error::InvalidMessage(format!("Encode error: {e}")))?;
            write_u32(cert_len, &mut msg)?;
            cert.encode(&mut msg)
                .map_err(|e| ssh_agent_client_rs::Error::InvalidMessage(format!("Encode error: {e}")))?;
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
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let resp_len = u32::from_be_bytes(len_buf) as usize;

    let mut response = vec![0u8; resp_len];
    stream.read_exact(&mut response)?;

    let msg_type = response[0];
    if msg_type == SSH_AGENT_FAILURE {
        return Err(ssh_agent_client_rs::Error::RemoteFailure);
    }
    if msg_type != SSH_AGENT_SIGN_RESPONSE {
        return Err(ssh_agent_client_rs::Error::InvalidMessage(format!(
            "Expected SIGN_RESPONSE (14), got {msg_type}"
        )));
    }

    // Response body after type byte: string signature_blob
    // Read the outer length-prefixed signature blob
    let body = &response[1..];
    if body.len() < 4 {
        return Err(ssh_agent_client_rs::Error::InvalidMessage(
            "Response too short".to_string(),
        ));
    }
    let sig_blob_len = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
    let sig_blob = &body[4..];
    if sig_blob.len() < sig_blob_len {
        return Err(ssh_agent_client_rs::Error::InvalidMessage(
            "Signature blob truncated".to_string(),
        ));
    }

    Ok(sig_blob[..sig_blob_len].to_vec())
}

fn write_u32(value: usize, output: &mut impl Write) -> Result<()> {
    let value = u32::try_from(value).map_err(|_| {
        ssh_agent_client_rs::Error::InvalidMessage(format!(
            "Could not encode {value} into u32"
        ))
    })?;
    output.write_all(&value.to_be_bytes())?;
    Ok(())
}
