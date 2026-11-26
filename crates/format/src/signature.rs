//! The operator's signature over a snapshot's identity (platform ledger A-7 and A-15).
//!
//! A profile whose genesis discharge names `signed_manifest_verified_by_every_node` has every
//! snapshot that claims it carry the operator's signature. The signature covers the identity, so it
//! sits beside the snapshot and outside it: `<store>/signatures/<identity>.json`, in canonical JSON
//! `{"identity", "key", "signature"}`. The key is the operator's Ed25519 public key, and the
//! signature is over the identity's 64 hex characters, both in lowercase hex.
//!
//! The private key stays in a file of its own, outside every snapshot, ledger and record. A verifier
//! names the public key it trusts, as a reader names the certificate it trusts. So a new key needs
//! no new profile, and the same snapshot identity holds whichever operator signs it.

use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::{canonical_value, digest, from_canonical, Map, Value};

/// The genesis discharge that makes a profile's snapshots carry a signature.
pub const DISCHARGE: &str = "signed_manifest_verified_by_every_node";

/// Whether a platform profile's genesis discharge asks for a signed snapshot.
pub fn required(profile: &Value) -> bool {
    profile.at(&["declaration", "genesis_discharge", "discharged_by"]).is_some_and(|d| d.strs().contains(&DISCHARGE))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(text: &str, what: &str) -> Result<[u8; N], String> {
    let t = text.trim();
    if t.len() != 2 * N || !t.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(format!("{what} is not {} lowercase hex characters", 2 * N));
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&t[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

/// Where a snapshot's signature lives: beside its folder, in the store's `signatures/`.
pub fn path_of(dir: &Path) -> Result<PathBuf, String> {
    let id = dir.file_name().and_then(|n| n.to_str()).ok_or("the snapshot folder has no name")?;
    let store = dir.parent().ok_or("the snapshot folder sits in no store")?;
    Ok(store.join("signatures").join(format!("{id}.json")))
}

/// Make a new operator key: `<base>.key` holds the private key and only its owner may read it,
/// `<base>.pub` the public key. Refuse to replace a key that exists. Give the public key.
pub fn keygen(base: &Path) -> Result<String, String> {
    let (key, public) = (base.with_extension("key"), base.with_extension("pub"));
    if key.exists() || public.exists() {
        return Err(format!("{} already holds an operator key", key.display()));
    }
    let mut seed = [0u8; 32];
    use std::io::Read;
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut seed)).map_err(|e| format!("no randomness: {e}"))?;
    let signing = SigningKey::from_bytes(&seed);
    let public_hex = hex(signing.verifying_key().as_bytes());
    if let Some(parent) = key.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&key).map_err(|e| e.to_string())?;
        f.write_all(format!("{}\n", hex(&seed)).as_bytes()).map_err(|e| e.to_string())?;
    }
    std::fs::write(&public, format!("{public_hex}\n")).map_err(|e| e.to_string())?;
    Ok(public_hex)
}

fn signing_key(key_file: &Path) -> Result<SigningKey, String> {
    let text = std::fs::read_to_string(key_file).map_err(|e| format!("the operator key {}: {e}", key_file.display()))?;
    Ok(SigningKey::from_bytes(&unhex::<32>(&text, "the operator key")?))
}

/// The public key of an operator key file.
pub fn public_of(key_file: &Path) -> Result<String, String> {
    Ok(hex(signing_key(key_file)?.verifying_key().as_bytes()))
}

/// The public key a public key file holds.
pub fn read_public(pub_file: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(pub_file).map_err(|e| format!("the trusted key {}: {e}", pub_file.display()))?;
    Ok(hex(&unhex::<32>(&text, "the trusted key")?))
}

fn identity_of(dir: &Path) -> Result<String, String> {
    let id = digest(&std::fs::read(dir.join("root.json")).map_err(|e| format!("root.json: {e}"))?);
    if dir.file_name().and_then(|n| n.to_str()) != Some(id.as_str()) {
        return Err(format!("the folder is not named by its root's digest {id}"));
    }
    Ok(id)
}

/// Sign a sealed snapshot's identity with the operator key, and write the signature beside it.
/// Ed25519 signs deterministically, so signing again with the same key writes the same bytes.
/// Refuse to replace a signature another key made.
pub fn sign(dir: &Path, key_file: &Path) -> Result<(), String> {
    let id = identity_of(dir)?;
    let key = signing_key(key_file)?;
    let mut m = Map::default();
    m.insert("identity".into(), Value::Str(id.clone()));
    m.insert("key".into(), Value::Str(hex(key.verifying_key().as_bytes())));
    m.insert("signature".into(), Value::Str(hex(&key.sign(id.as_bytes()).to_bytes())));
    let bytes = canonical_value(&Value::Map(m)).map_err(|r| r.0)?;
    let at = path_of(dir)?;
    if let Ok(held) = std::fs::read(&at) {
        if held != bytes {
            return Err(format!("snapshot {id} already carries a signature by another key"));
        }
        return Ok(());
    }
    std::fs::create_dir_all(at.parent().unwrap()).map_err(|e| e.to_string())?;
    std::fs::write(at, bytes).map_err(|e| e.to_string())
}

/// Verify a snapshot's signature against the public key the verifier trusts. Refuse a snapshot with
/// no signature, one another key made, and one whose identity or signature does not hold.
pub fn verify(dir: &Path, trusted: &str) -> Result<(), String> {
    let id = identity_of(dir)?;
    let at = path_of(dir)?;
    let bytes = std::fs::read(&at).map_err(|_| format!("signature: snapshot {id} carries no signature, and its profile asks for one"))?;
    let sig = from_canonical(&bytes).map_err(|r| format!("signature: {}", r.0))?;
    let field = |k: &str| sig.get(k).and_then(Value::as_str).ok_or_else(|| format!("signature: no {k}"));
    if field("identity")? != id {
        return Err(format!("signature: it signs {}, and the snapshot is {id}", field("identity")?));
    }
    if field("key")? != trusted {
        return Err(format!("signature: key {} signed it, and the verifier trusts {trusted}", field("key")?));
    }
    let key = VerifyingKey::from_bytes(&unhex::<32>(trusted, "the trusted key")?).map_err(|e| format!("signature: {e}"))?;
    let s = Signature::from_bytes(&unhex::<64>(field("signature")?, "the signature")?);
    key.verify(id.as_bytes(), &s).map_err(|_| format!("signature: the signature over {id} does not hold"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(store: &Path) -> PathBuf {
        let root = b"{\"format\":\"test\"}";
        let dir = store.join(digest(root));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("root.json"), root).unwrap();
        dir
    }

    #[test]
    fn signs_and_verifies_and_refuses_another_key() {
        let t = std::env::temp_dir().join(format!("pgc-sign-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        let dir = snapshot(&t.join("snapshots"));
        let public = keygen(&t.join("keys/op")).unwrap();
        assert!(keygen(&t.join("keys/op")).is_err());
        assert!(verify(&dir, &public).unwrap_err().contains("carries no signature"));
        sign(&dir, &t.join("keys/op.key")).unwrap();
        sign(&dir, &t.join("keys/op.key")).unwrap();
        verify(&dir, &public).unwrap();
        let other = keygen(&t.join("keys/other")).unwrap();
        assert!(verify(&dir, &other).unwrap_err().contains("the verifier trusts"));
        assert!(sign(&dir, &t.join("keys/other.key")).unwrap_err().contains("another key"));
        let at = path_of(&dir).unwrap();
        let forged = std::fs::read_to_string(&at).unwrap().replace(&public, &other);
        std::fs::write(&at, forged).unwrap();
        assert!(verify(&dir, &other).unwrap_err().contains("does not hold"));
        std::fs::remove_dir_all(&t).unwrap();
    }
}
