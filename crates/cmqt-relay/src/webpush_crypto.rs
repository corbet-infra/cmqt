//! The cryptography of Web Push: message encryption (RFC 8291, the `aes128gcm` content coding of
//! RFC 8188 with one record) and the VAPID token (RFC 8292, an ES256 JWT). Everything comes from
//! aws-lc-rs, which rustls already brings: ECDH and ECDSA on P-256, HKDF-SHA256, AES-128-GCM.

use aws_lc_rs::signature::KeyPair;
use aws_lc_rs::{aead, agreement, hkdf, rand::SystemRandom, signature};
use base64::Engine;
use std::os::unix::fs::PermissionsExt;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Base64url without padding, as every Web Push field is written.
pub fn b64(d: &[u8]) -> String {
    B64.encode(d)
}

/// Base64url, with or without padding.
pub fn b64d(s: &str) -> Option<Vec<u8>> {
    B64.decode(s.trim().trim_end_matches('=')).ok()
}

/// The record size announced in the header; the one record is far below it.
const RECORD_SIZE: u32 = 4096;
/// Salt (16), record size (4), key id length (1) and the sender's public key (65).
pub const HEADER: usize = 86;
/// Largest plaintext: push services take a body of 4096 bytes, of which the header, the
/// padding delimiter and the tag are 103.
pub const MAX_PLAINTEXT: usize = 4096 - HEADER - 1 - 16;

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-SHA256, extract and expand in one; `info` is given in pieces.
fn derive(salt: &[u8], ikm: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<(), String> {
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
        .extract(ikm)
        .expand(info, Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .map_err(|_| "hkdf".to_string())
}

/// The content encryption key and nonce of RFC 8291 section 3.4 from the ECDH secret.
fn keys(
    ecdh_secret: &[u8],
    auth: &[u8],
    ua_public: &[u8],
    as_public: &[u8],
    salt: &[u8],
) -> Result<([u8; 16], [u8; 12]), String> {
    let mut ikm = [0u8; 32];
    derive(
        auth,
        ecdh_secret,
        &[b"WebPush: info\0", ua_public, as_public],
        &mut ikm,
    )?;
    let (mut cek, mut nonce) = ([0u8; 16], [0u8; 12]);
    derive(salt, &ikm, &[b"Content-Encoding: aes128gcm\0"], &mut cek)?;
    derive(salt, &ikm, &[b"Content-Encoding: nonce\0"], &mut nonce)?;
    Ok((cek, nonce))
}

fn cipher(cek: &[u8; 16]) -> Result<aead::LessSafeKey, String> {
    aead::UnboundKey::new(&aead::AES_128_GCM, cek)
        .map(aead::LessSafeKey::new)
        .map_err(|_| "aes key".to_string())
}

/// Encrypt with a given sender key and salt (the RFC's example fixes both).
fn encrypt_with(
    plaintext: &[u8],
    ua_public: &[u8],
    auth: &[u8],
    as_private: &agreement::PrivateKey,
    salt: &[u8; 16],
) -> Result<Vec<u8>, String> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(format!(
            "payload of {} bytes: at most {MAX_PLAINTEXT}",
            plaintext.len()
        ));
    }
    let as_public = as_private
        .compute_public_key()
        .map_err(|_| "sender key".to_string())?;
    let as_public = as_public.as_ref();
    let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, ua_public);
    let (cek, nonce) = agreement::agree(as_private, peer, "p256dh key".to_string(), |secret| {
        keys(secret, auth, ua_public, as_public, salt)
    })?;
    // One record: the plaintext, then the delimiter of the last record (2), no padding.
    let mut record = Vec::with_capacity(plaintext.len() + 17);
    record.extend_from_slice(plaintext);
    record.push(2);
    cipher(&cek)?
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::empty(),
            &mut record,
        )
        .map_err(|_| "aes seal".to_string())?;
    let mut body = Vec::with_capacity(HEADER + record.len());
    body.extend_from_slice(salt);
    body.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    body.push(as_public.len() as u8);
    body.extend_from_slice(as_public);
    body.extend_from_slice(&record);
    Ok(body)
}

/// The body of a push message for the subscription keys `ua_public` (p256dh, 65 bytes) and `auth`
/// (16 bytes): a new sender key and a new salt for every message.
pub fn encrypt(plaintext: &[u8], ua_public: &[u8], auth: &[u8]) -> Result<Vec<u8>, String> {
    let rng = SystemRandom::new();
    let key = agreement::PrivateKey::generate(&agreement::ECDH_P256)
        .map_err(|_| "sender key".to_string())?;
    let mut salt = [0u8; 16];
    aws_lc_rs::rand::SecureRandom::fill(&rng, &mut salt).map_err(|_| "salt".to_string())?;
    encrypt_with(plaintext, ua_public, auth, &key, &salt)
}

/// `true` when `p256dh` is a point a message can be encrypted for and `auth` has 16 bytes.
pub fn usable_keys(ua_public: &[u8], auth: &[u8]) -> bool {
    ua_public.len() == 65 && auth.len() == 16 && encrypt(b"", ua_public, auth).is_ok()
}

/// The application server's signing key (RFC 8292).
pub struct Vapid {
    key: signature::EcdsaKeyPair,
    /// The public key, uncompressed, base64url: what a page passes as `applicationServerKey`.
    pub public: String,
}

const ES256: &signature::EcdsaSigningAlgorithm = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;

impl Vapid {
    /// A key from the content of a key file: PEM (PKCS#8 or SEC1), the raw 32-byte scalar, or
    /// that scalar as base64url text.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
        let text = std::str::from_utf8(raw).ok().map(str::trim);
        let key = if raw.len() == 32 {
            Self::from_scalar(raw)?
        } else if text.is_some_and(|t| t.starts_with("-----BEGIN")) {
            match PrivateKeyDer::from_pem_slice(raw).map_err(|e| format!("pem: {e}"))? {
                PrivateKeyDer::Pkcs8(d) => {
                    signature::EcdsaKeyPair::from_pkcs8(ES256, d.secret_pkcs8_der())
                }
                PrivateKeyDer::Sec1(d) => {
                    signature::EcdsaKeyPair::from_private_key_der(ES256, d.secret_sec1_der())
                }
                _ => return Err("not an EC private key".into()),
            }
            .map_err(|_| "not a P-256 private key".to_string())?
        } else {
            let scalar = text.and_then(b64d).filter(|s| s.len() == 32);
            Self::from_scalar(&scalar.ok_or("expected PEM, 32 raw bytes or base64url of them")?)?
        };
        let public = b64(key.public_key().as_ref());
        Ok(Vapid { key, public })
    }

    fn from_scalar(scalar: &[u8]) -> Result<signature::EcdsaKeyPair, String> {
        let bad = || "not a P-256 private key".to_string();
        let public = agreement::PrivateKey::from_private_key(&agreement::ECDH_P256, scalar)
            .map_err(|_| bad())?
            .compute_public_key()
            .map_err(|_| bad())?;
        signature::EcdsaKeyPair::from_private_key_and_public_key(ES256, scalar, public.as_ref())
            .map_err(|_| bad())
    }

    /// Load a key file. Like the relay's other key files it must not be readable by group or
    /// others (a systemd credential, 0440 under `/run/credentials/`, is accepted).
    pub fn load(path: &str) -> Result<Self, String> {
        let meta = std::fs::metadata(path).map_err(|e| format!("vapid key {path}: {e}"))?;
        let mode = meta.permissions().mode() & 0o777;
        let credential = path.starts_with("/run/credentials/") && mode == 0o440;
        if mode & 0o177 != 0 && !credential {
            return Err(format!(
                "vapid key {path} has mode {mode:o}; it must be 0600 (no group/other access)"
            ));
        }
        let raw = std::fs::read(path).map_err(|e| format!("vapid key {path}: {e}"))?;
        Self::from_bytes(&raw).map_err(|e| format!("vapid key {path}: {e}"))
    }

    /// The signed token for the push service at `audience` (its origin), valid until `exp`.
    pub fn jwt(&self, audience: &str, subject: &str, exp: u64) -> Result<String, String> {
        let claims = serde_json::json!({"aud": audience, "exp": exp, "sub": subject});
        let mut t = b64(br#"{"typ":"JWT","alg":"ES256"}"#);
        t.push('.');
        t.push_str(&b64(claims.to_string().as_bytes()));
        let sig = self
            .key
            .sign(&SystemRandom::new(), t.as_bytes())
            .map_err(|_| "vapid signature".to_string())?;
        t.push('.');
        t.push_str(&b64(sig.as_ref()));
        Ok(t)
    }

    /// The `Authorization` header value of RFC 8292 section 3.
    pub fn authorization(&self, audience: &str, subject: &str, exp: u64) -> Result<String, String> {
        Ok(format!(
            "vapid t={}, k={}",
            self.jwt(audience, subject, exp)?,
            self.public
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use aws_lc_rs::encoding::{AsBigEndian, EcPrivateKeyBin};

    /// What a user agent does with a message: the plaintext, from its private key and `auth`.
    pub(crate) fn decrypt(body: &[u8], ua_private: &[u8], auth: &[u8]) -> Result<Vec<u8>, String> {
        if body.len() < HEADER + 17 || body[20] != 65 {
            return Err("header".into());
        }
        let (salt, as_public, mut record) =
            (&body[..16], &body[21..HEADER], body[HEADER..].to_vec());
        let key = agreement::PrivateKey::from_private_key(&agreement::ECDH_P256, ua_private)
            .map_err(|_| "ua key".to_string())?;
        let ua_public = key.compute_public_key().map_err(|_| "ua key".to_string())?;
        let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, as_public);
        let (cek, nonce) = agreement::agree(&key, peer, "ecdh".to_string(), |secret| {
            keys(secret, auth, ua_public.as_ref(), as_public, salt)
        })?;
        let plain = cipher(&cek)?
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::empty(),
                &mut record,
            )
            .map_err(|_| "tag".to_string())?;
        match plain.split_last() {
            Some((2, text)) => Ok(text.to_vec()),
            _ => Err("delimiter".into()),
        }
    }

    /// A user agent's key pair: (private scalar, public point).
    pub(crate) fn ua_keys() -> (Vec<u8>, Vec<u8>) {
        let key = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
        let private: EcPrivateKeyBin = key.as_be_bytes().unwrap();
        (
            private.as_ref().to_vec(),
            key.compute_public_key().unwrap().as_ref().to_vec(),
        )
    }

    // RFC 8291, section 5 and appendix A.
    const PLAINTEXT: &[u8] = b"When I grow up, I want to be a watermelon";
    const AS_PRIVATE: &str = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw";
    const AS_PUBLIC: &str =
        "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8";
    const UA_PRIVATE: &str = "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94";
    const UA_PUBLIC: &str =
        "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4";
    const AUTH: &str = "BTBZMqHH6r4Tts7J_aSIgg";
    const SALT: &str = "DGv6ra1nlYgDCS1FRnbzlw";
    const HEADER_B64: &str = "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8";
    const CIPHERTEXT: &str =
        "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ";

    #[test]
    fn rfc_8291_example_is_reproduced_exactly() {
        let d = |s| b64d(s).unwrap();
        // The intermediate values of appendix A.
        let key =
            agreement::PrivateKey::from_private_key(&agreement::ECDH_P256, &d(AS_PRIVATE)).unwrap();
        assert_eq!(b64(key.compute_public_key().unwrap().as_ref()), AS_PUBLIC);
        let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, d(UA_PUBLIC));
        let (secret, cek, nonce) = agreement::agree(&key, peer, "ecdh".to_string(), |s| {
            let (cek, nonce) = keys(s, &d(AUTH), &d(UA_PUBLIC), &d(AS_PUBLIC), &d(SALT))?;
            Ok((b64(s), b64(&cek), b64(&nonce)))
        })
        .unwrap();
        assert_eq!(secret, "kyrL1jIIOHEzg3sM2ZWRHDRB62YACZhhSlknJ672kSs");
        assert_eq!(cek, "oIhVW04MRdy2XN9CiKLxTg");
        assert_eq!(nonce, "4h_95klXJ5E_qnoN");
        // The whole message body of section 5: the header, then the ciphertext.
        let salt: [u8; 16] = d(SALT).try_into().unwrap();
        let body = encrypt_with(PLAINTEXT, &d(UA_PUBLIC), &d(AUTH), &key, &salt).unwrap();
        assert_eq!(b64(&body[..HEADER]), HEADER_B64);
        assert_eq!(b64(&body[HEADER..]), CIPHERTEXT);
        assert_eq!(body.len(), HEADER + 58);
        // And the receiver's side of it.
        assert_eq!(decrypt(&body, &d(UA_PRIVATE), &d(AUTH)).unwrap(), PLAINTEXT);
    }

    #[test]
    fn every_message_has_its_own_key_and_salt_and_decrypts() {
        let (private, public) = ua_keys();
        let auth = [7u8; 16];
        let text = br#"{"title":"disk full","body":"srv: 97 %"}"#;
        let (a, b) = (
            encrypt(text, &public, &auth).unwrap(),
            encrypt(text, &public, &auth).unwrap(),
        );
        assert_ne!(a[..16], b[..16]);
        assert_ne!(a[21..HEADER], b[21..HEADER]);
        assert_ne!(a[HEADER..], b[HEADER..]);
        assert_eq!(a.len(), HEADER + text.len() + 17);
        assert_eq!(decrypt(&a, &private, &auth).unwrap(), text);
        assert_eq!(decrypt(&b, &private, &auth).unwrap(), text);
        // Another auth secret, another key or a changed byte: no plaintext.
        assert!(decrypt(&a, &private, &[8u8; 16]).is_err());
        assert!(decrypt(&a, &ua_keys().0, &auth).is_err());
        let mut t = a.clone();
        *t.last_mut().unwrap() ^= 1;
        assert!(decrypt(&t, &private, &auth).is_err());
    }

    #[test]
    fn payload_and_key_limits() {
        let (_, public) = ua_keys();
        let auth = [1u8; 16];
        let largest = vec![b'x'; MAX_PLAINTEXT];
        assert_eq!(encrypt(&largest, &public, &auth).unwrap().len(), 4096);
        assert!(encrypt(&[largest, vec![b'x']].concat(), &public, &auth).is_err());
        assert!(usable_keys(&public, &auth));
        assert!(!usable_keys(&public, &auth[..15]));
        assert!(!usable_keys(&public[..64], &auth));
        // 65 bytes that are not a point of the curve.
        let mut off = public.clone();
        off[64] ^= 1;
        assert!(!usable_keys(&off, &auth));
    }

    /// A P-256 key made for the test run: as PKCS#8 PEM, as SEC1 PEM, as its raw scalar, and
    /// its public point in base64url.
    fn test_key() -> (String, String, Vec<u8>, String) {
        let (scalar, public) = ua_keys();
        // SEC1 (RFC 5915): version, the scalar, the curve, the public point.
        let mut sec1 = vec![0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20];
        sec1.extend_from_slice(&scalar);
        sec1.extend_from_slice(&[0xa0, 0x0a, 0x06, 0x08]);
        sec1.extend_from_slice(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
        sec1.extend_from_slice(&[0xa1, 0x44, 0x03, 0x42, 0x00]);
        sec1.extend_from_slice(&public);
        // PKCS#8 (RFC 5958): version, id-ecPublicKey with the curve, the SEC1 key.
        let mut pkcs8 = vec![0x30, 0x81, 0x93, 0x02, 0x01, 0x00, 0x30, 0x13];
        pkcs8.extend_from_slice(&[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
        pkcs8.extend_from_slice(&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
        pkcs8.extend_from_slice(&[0x04, 0x79]);
        pkcs8.extend_from_slice(&sec1);
        let pem = |label: &str, der: &[u8]| {
            let text = base64::engine::general_purpose::STANDARD.encode(der);
            let lines: Vec<&str> = text
                .as_bytes()
                .chunks(64)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect();
            format!(
                "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
                lines.join("\n")
            )
        };
        (
            pem("PRIVATE KEY", &pkcs8),
            pem("EC PRIVATE KEY", &sec1),
            scalar,
            b64(&public),
        )
    }

    #[test]
    fn a_vapid_key_loads_from_pem_raw_bytes_and_base64url() {
        let (pem, sec1, scalar, public) = test_key();
        for form in [
            pem.as_bytes(),
            sec1.as_bytes(),
            &scalar[..],
            b64(&scalar).as_bytes(),
            format!("{}\n", b64(&scalar)).as_bytes(),
        ] {
            assert_eq!(Vapid::from_bytes(form).unwrap().public, public);
        }
        assert_eq!(b64d(&public).unwrap().len(), 65);
        // A PEM frame around something that is no key (put together here, so that no text in
        // the repository looks like a key file).
        let label = "PRIVATE KEY";
        let empty_pem = format!("-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n");
        for bad in [
            &b""[..],
            b"hello",
            &[0u8; 32],
            &[0xffu8; 32],
            &scalar[..31],
            empty_pem.as_bytes(),
        ] {
            assert!(Vapid::from_bytes(bad).is_err());
        }
        // The file must be private.
        let dir = std::env::temp_dir().join(format!("cmqt-vapid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("vapid.key");
        std::fs::write(&p, &scalar).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            Vapid::load(p.to_str().unwrap())
                .err()
                .unwrap()
                .contains("0600")
        );
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(Vapid::load(p.to_str().unwrap()).unwrap().public, public);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_vapid_token_is_an_es256_jwt_that_verifies() {
        let (_, _, scalar, public) = test_key();
        let v = Vapid::from_bytes(&scalar).unwrap();
        let header = v
            .authorization(
                "https://fcm.googleapis.com",
                "mailto:ops@example.org",
                1_800_000_000,
            )
            .unwrap();
        let (t, k) = header
            .strip_prefix("vapid t=")
            .and_then(|r| r.split_once(", k="))
            .unwrap();
        assert_eq!(k, public);
        let parts: Vec<&str> = t.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert!(!t.contains('=') && !t.contains('+') && !t.contains('/'));
        let json =
            |p: &str| serde_json::from_slice::<serde_json::Value>(&b64d(p).unwrap()).unwrap();
        assert_eq!(
            json(parts[0]),
            serde_json::json!({"typ": "JWT", "alg": "ES256"})
        );
        assert_eq!(
            json(parts[1]),
            serde_json::json!({
                "aud": "https://fcm.googleapis.com",
                "exp": 1_800_000_000u64,
                "sub": "mailto:ops@example.org"
            })
        );
        // The signature is r and s, 32 bytes each, over the first two parts, and verifies with
        // the public key the header carries.
        let sig = b64d(parts[2]).unwrap();
        assert_eq!(sig.len(), 64);
        let signed = format!("{}.{}", parts[0], parts[1]);
        let key = signature::UnparsedPublicKey::new(
            &signature::ECDSA_P256_SHA256_FIXED,
            b64d(k).unwrap(),
        );
        key.verify(signed.as_bytes(), &sig).unwrap();
        assert!(key.verify(format!("{signed}x").as_bytes(), &sig).is_err());
        let other = Vapid::from_bytes(&test_key().2).unwrap();
        let foreign = signature::UnparsedPublicKey::new(
            &signature::ECDSA_P256_SHA256_FIXED,
            b64d(&other.public).unwrap(),
        );
        assert!(foreign.verify(signed.as_bytes(), &sig).is_err());
    }
}
