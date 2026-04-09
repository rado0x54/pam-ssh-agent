use anyhow::{Result, anyhow};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use ssh_key::public::SkEcdsaSha2NistP256;

/// Parsed WebAuthn SK ECDSA signature fields from an SSH agent response.
struct WebAuthnSignature {
    ecdsa_sig_bytes: Vec<u8>,
    flags: u8,
    counter: u32,
    client_data_json: String,
}

/// Verify a WebAuthn SK ECDSA signature from the raw SSH signature blob.
///
/// The raw blob format (WebAuthn variant) is:
/// ```text
/// string  algorithm ("sk-ecdsa-sha2-nistp256@openssh.com" or "webauthn-...")
/// string  ecdsa_signature (mpint R || mpint S)
/// byte    flags
/// uint32  counter
/// string  origin
/// string  clientDataJSON
/// string  extensions (CBOR, typically empty)
/// ```
///
/// Verification constructs:
///   signed_data = SHA256(application) || flags || counter || SHA256(clientDataJSON)
/// and verifies the ECDSA P-256 signature over signed_data.
pub fn verify_webauthn_sk(
    sk_key: &SkEcdsaSha2NistP256,
    challenge: &[u8],
    raw_sig_blob: &[u8],
) -> Result<()> {
    let sig = parse_webauthn_signature(raw_sig_blob)?;

    // Validate the challenge is embedded in clientDataJSON
    validate_challenge(&sig.client_data_json, challenge)?;

    // Construct signed_data: SHA256(application) || flags || counter || SHA256(clientDataJSON)
    let app_hash = Sha256::digest(sk_key.application().as_bytes());
    let msg_hash = Sha256::digest(sig.client_data_json.as_bytes());

    let mut signed_data = Vec::with_capacity(32 + 1 + 4 + 32);
    signed_data.extend(&app_hash);
    signed_data.push(sig.flags);
    signed_data.extend(&sig.counter.to_be_bytes());
    signed_data.extend(&msg_hash);

    // Verify ECDSA P-256 signature over signed_data
    verify_ecdsa_p256(sk_key, &sig.ecdsa_sig_bytes, &signed_data)?;

    Ok(())
}

/// Verify an ECDSA P-256 signature using the pure Rust p256 crate.
#[cfg(not(feature = "native-crypto"))]
fn verify_ecdsa_p256(
    sk_key: &SkEcdsaSha2NistP256,
    ecdsa_sig_bytes: &[u8],
    signed_data: &[u8],
) -> Result<()> {
    use p256::ecdsa::signature::Verifier;

    let ecdsa_sig = parse_ecdsa_p256_signature(ecdsa_sig_bytes)?;
    let verifying_key = p256::ecdsa::VerifyingKey::from_encoded_point(sk_key.ec_point())
        .map_err(|e| anyhow!("Invalid EC point for verification: {e}"))?;
    verifying_key
        .verify(signed_data, &ecdsa_sig)
        .map_err(|e| anyhow!("WebAuthn ECDSA signature verification failed: {e}"))?;
    Ok(())
}

/// Verify an ECDSA P-256 signature using OpenSSL (FIPS-compatible path).
#[cfg(feature = "native-crypto")]
fn verify_ecdsa_p256(
    sk_key: &SkEcdsaSha2NistP256,
    ecdsa_sig_bytes: &[u8],
    signed_data: &[u8],
) -> Result<()> {
    use openssl::ec::{EcGroup, EcKey, EcPoint};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::sign::Verifier;

    // Build the EC public key from the SK key's EC point
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|e| anyhow!("Failed to create EC group: {e}"))?;
    let ec_bytes = sk_key.ec_point().as_bytes();
    let mut ctx = openssl::bn::BigNumContext::new()
        .map_err(|e| anyhow!("Failed to create BigNum context: {e}"))?;
    let point = EcPoint::from_bytes(&group, ec_bytes, &mut ctx)
        .map_err(|e| anyhow!("Failed to parse EC point: {e}"))?;
    let ec_key = EcKey::from_public_key(&group, &point)
        .map_err(|e| anyhow!("Failed to create EC key: {e}"))?;
    ec_key
        .check_key()
        .map_err(|e| anyhow!("EC key check failed: {e}"))?;
    let pkey = PKey::from_ec_key(ec_key)
        .map_err(|e| anyhow!("Failed to create PKey: {e}"))?;

    // Convert SSH mpint ECDSA signature to DER format for OpenSSL
    let der_sig = ecdsa_sig_to_der(ecdsa_sig_bytes)?;

    // Verify with SHA-256
    let mut verifier = Verifier::new(MessageDigest::sha256(), &pkey)
        .map_err(|e| anyhow!("Failed to create verifier: {e}"))?;
    let valid = verifier
        .verify_oneshot(&der_sig, signed_data)
        .map_err(|e| anyhow!("Verification error: {e}"))?;
    if !valid {
        return Err(anyhow!("WebAuthn ECDSA signature verification failed"));
    }
    Ok(())
}

/// Convert an ECDSA signature from SSH mpint format to DER format.
#[cfg(feature = "native-crypto")]
fn ecdsa_sig_to_der(sig_bytes: &[u8]) -> Result<Vec<u8>> {
    let sig = parse_ecdsa_p256_signature(sig_bytes)?;
    Ok(sig.to_der().as_bytes().to_vec())
}

/// Determine if a key is a WebAuthn SK key (application != "ssh:").
pub fn is_webauthn_sk(application: &str) -> bool {
    application != "ssh:"
}

/// Determine if a raw signature blob looks like a WebAuthn SK signature by checking
/// the algorithm string and/or the presence of extra fields after flags+counter.
pub fn is_webauthn_signature(raw_sig_blob: &[u8], application: &str) -> bool {
    if let Ok(algo) = read_ssh_string(raw_sig_blob) {
        let algo_str = String::from_utf8_lossy(algo);
        if algo_str == "webauthn-sk-ecdsa-sha2-nistp256@openssh.com" {
            return true;
        }
        if algo_str == "sk-ecdsa-sha2-nistp256@openssh.com" && application != "ssh:" {
            return true;
        }
    }
    false
}

fn parse_webauthn_signature(raw: &[u8]) -> Result<WebAuthnSignature> {
    let mut reader = raw;

    // algorithm string (skip it, already validated)
    let _algo = read_ssh_string_advance(&mut reader)?;

    // ecdsa_signature blob (contains mpint R, mpint S)
    let ecdsa_sig_bytes = read_ssh_string_advance(&mut reader)?.to_vec();

    // flags (1 byte)
    if reader.is_empty() {
        return Err(anyhow!("Missing flags in SK signature"));
    }
    let flags = reader[0];
    reader = &reader[1..];

    // counter (4 bytes, big-endian)
    if reader.len() < 4 {
        return Err(anyhow!("Missing counter in SK signature"));
    }
    let counter = u32::from_be_bytes([reader[0], reader[1], reader[2], reader[3]]);
    reader = &reader[4..];

    // origin string (WebAuthn-specific)
    let _origin = read_ssh_string_advance(&mut reader)?;

    // clientDataJSON string
    let client_data_json_bytes = read_ssh_string_advance(&mut reader)?;
    let client_data_json = std::str::from_utf8(client_data_json_bytes)
        .map_err(|e| anyhow!("clientDataJSON is not valid UTF-8: {e}"))?
        .to_string();

    // extensions (CBOR, typically empty — we skip it)
    // remaining bytes are the extensions string, which we don't need for verification

    Ok(WebAuthnSignature {
        ecdsa_sig_bytes,
        flags,
        counter,
        client_data_json,
    })
}

fn validate_challenge(client_data_json: &str, challenge: &[u8]) -> Result<()> {
    let parsed: serde_json::Value =
        serde_json::from_str(client_data_json).map_err(|e| anyhow!("Invalid clientDataJSON: {e}"))?;

    let expected_challenge = URL_SAFE_NO_PAD.encode(challenge);

    let actual_challenge = parsed
        .get("challenge")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("clientDataJSON missing 'challenge' field"))?;

    if actual_challenge != expected_challenge {
        return Err(anyhow!(
            "Challenge mismatch in clientDataJSON: expected {expected_challenge}, got {actual_challenge}"
        ));
    }

    Ok(())
}

/// Parse an ECDSA P-256 signature from SSH mpint wire format (mpint R || mpint S).
fn parse_ecdsa_p256_signature(sig_bytes: &[u8]) -> Result<p256::ecdsa::Signature> {
    let mut reader = sig_bytes;

    let r_bytes = read_ssh_mpint(&mut reader)?;
    let s_bytes = read_ssh_mpint(&mut reader)?;

    // Pad or truncate to 32 bytes (P-256 field size)
    let r = pad_to_field_size(&r_bytes, 32)?;
    let s = pad_to_field_size(&s_bytes, 32)?;

    p256::ecdsa::Signature::from_scalars(r, s)
        .map_err(|e| anyhow!("Invalid ECDSA signature components: {e}"))
}

/// Read an SSH mpint (signed big-endian integer) and return the unsigned bytes.
fn read_ssh_mpint<'a>(reader: &mut &'a [u8]) -> Result<&'a [u8]> {
    let bytes = read_ssh_string_advance(reader)?;
    // mpint may have a leading zero byte for sign — strip it
    if bytes.first() == Some(&0) && bytes.len() > 1 {
        Ok(&bytes[1..])
    } else {
        Ok(bytes)
    }
}

/// Read a length-prefixed SSH string, returning the contents and advancing the reader.
fn read_ssh_string_advance<'a>(reader: &mut &'a [u8]) -> Result<&'a [u8]> {
    if reader.len() < 4 {
        return Err(anyhow!("Buffer too short for SSH string length"));
    }
    let len = u32::from_be_bytes([reader[0], reader[1], reader[2], reader[3]]) as usize;
    *reader = &reader[4..];
    if reader.len() < len {
        return Err(anyhow!(
            "SSH string length {len} exceeds remaining buffer {}",
            reader.len()
        ));
    }
    let data = &reader[..len];
    *reader = &reader[len..];
    Ok(data)
}

/// Read a length-prefixed SSH string from the beginning of a slice (non-advancing).
fn read_ssh_string(data: &[u8]) -> Result<&[u8]> {
    if data.len() < 4 {
        return Err(anyhow!("Buffer too short for SSH string length"));
    }
    let len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let start = 4;
    if data.len() < start + len {
        return Err(anyhow!("SSH string truncated"));
    }
    Ok(&data[start..start + len])
}

/// Pad (or verify size of) a big-endian integer to the expected field size.
fn pad_to_field_size(bytes: &[u8], size: usize) -> Result<[u8; 32]> {
    if bytes.len() > size {
        return Err(anyhow!(
            "Integer too large: {} bytes for {size}-byte field",
            bytes.len()
        ));
    }
    let mut padded = [0u8; 32];
    padded[size - bytes.len()..].copy_from_slice(bytes);
    Ok(padded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ssh_string(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(&(data.len() as u32).to_be_bytes());
        out.extend(data);
        out
    }

    fn make_ssh_mpint(value: &[u8]) -> Vec<u8> {
        // Add leading zero if high bit is set (negative in two's complement)
        if !value.is_empty() && value[0] & 0x80 != 0 {
            let mut with_zero = vec![0u8];
            with_zero.extend(value);
            make_ssh_string(&with_zero)
        } else {
            make_ssh_string(value)
        }
    }

    #[test]
    fn test_validate_challenge() {
        let challenge = b"test-challenge-data-here!1234567";
        let encoded = URL_SAFE_NO_PAD.encode(challenge);
        let client_data = format!(
            r#"{{"type":"webauthn.get","challenge":"{encoded}","origin":"https://example.com"}}"#
        );
        assert!(validate_challenge(&client_data, challenge).is_ok());

        // Wrong challenge
        assert!(validate_challenge(&client_data, b"wrong-challenge").is_err());

        // Missing challenge field
        let bad_json = r#"{"type":"webauthn.get","origin":"https://example.com"}"#;
        assert!(validate_challenge(bad_json, challenge).is_err());
    }

    #[test]
    fn test_read_ssh_string() {
        let data = make_ssh_string(b"hello");
        assert_eq!(read_ssh_string(&data).unwrap(), b"hello");
    }

    #[test]
    fn test_read_ssh_mpint_strips_leading_zero() {
        // mpint with leading zero (positive number with high bit set)
        let mut reader: &[u8] = &make_ssh_mpint(&[0x80, 0x01]);
        let result = read_ssh_mpint(&mut reader).unwrap();
        assert_eq!(result, &[0x80, 0x01]);
    }

    #[test]
    fn test_is_webauthn_signature() {
        let mut sig = make_ssh_string(b"webauthn-sk-ecdsa-sha2-nistp256@openssh.com");
        sig.extend(vec![0; 100]); // dummy data
        assert!(is_webauthn_signature(&sig, "ssh:"));
        assert!(is_webauthn_signature(&sig, "https://example.com"));

        let mut sig = make_ssh_string(b"sk-ecdsa-sha2-nistp256@openssh.com");
        sig.extend(vec![0; 100]);
        assert!(!is_webauthn_signature(&sig, "ssh:"));
        assert!(is_webauthn_signature(&sig, "https://example.com"));
    }

    #[test]
    fn test_parse_ecdsa_p256_signature() {
        // Create valid 32-byte R and S values
        let r = [0x01u8; 32];
        let s = [0x02u8; 32];
        let mut sig_bytes = make_ssh_mpint(&r);
        sig_bytes.extend(make_ssh_mpint(&s));

        let sig = parse_ecdsa_p256_signature(&sig_bytes);
        assert!(sig.is_ok());
    }
}
