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
//!
//! **Each key has one fixed place beside the store, so nobody types it.** The signer role's folder,
//! `<beside the store>/signer/<platform>.key`, holds the private key. The worker role's data folder,
//! `<beside the store>/data/keys/<platform>.pub`, holds the public key each node trusts. The two
//! folders stay apart, so the folder a worker is given never holds the signing key.

use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::{canonical_value, from_canonical, Map, Value};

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

/// Where a snapshot's signature lives: in its store's `signatures/`, named by the identity it covers.
pub fn path_of(dir: &Path) -> Result<PathBuf, String> {
    let (id, _, store) = crate::names::placed(dir)?;
    Ok(store.join("signatures").join(format!("{id}.json")))
}

/// The platform a profile's identity names: `signed_federated` for `platform::PPNP_SIGNED_FEDERATED`.
fn platform_of(profile: &str) -> Result<String, String> {
    profile.strip_prefix("platform::PPNP_").map(str::to_lowercase).ok_or_else(|| format!("{profile} names no platform profile"))
}

/// The folder that holds a store, by the store's path alone.
fn beside(store: &Path) -> PathBuf {
    if store.as_os_str().is_empty() || store == Path::new(".") {
        return PathBuf::from("..");
    }
    match store.parent() {
        Some(p) if p.as_os_str().is_empty() => PathBuf::from("."),
        Some(p) => p.to_path_buf(),
        None => store.to_path_buf(),
    }
}

/// Where the signer role keeps a platform's private key: its own folder, beside the store.
pub fn signer_key(store: &Path, profile: &str) -> Result<PathBuf, String> {
    Ok(beside(store).join("signer").join(format!("{}.key", platform_of(profile)?)))
}

/// Where a node finds the public key it trusts for a platform: its data folder, beside the store.
pub fn trusted_key(store: &Path, profile: &str) -> Result<PathBuf, String> {
    Ok(beside(store).join("data").join("keys").join(format!("{}.pub", platform_of(profile)?)))
}

/// The public key a node trusts for the snapshot in `dir`, from its fixed place beside the store.
/// Refuse when the file is missing: a node never takes the key from the snapshot itself.
pub fn trusted_beside(dir: &Path, profile: &str) -> Result<String, String> {
    let at = trusted_key(&crate::names::placed(dir)?.2, profile)?;
    if !at.is_file() {
        return Err(format!("{profile} asks for a signed snapshot, and {} holds no trusted key: build the platform there, or give --trust <public key file>", at.display()));
    }
    read_public(&at)
}

/// The public key a snapshot's signature names. It proves nothing by itself: a verifier that trusts
/// no key of its own reports it, so a person can compare it with the operator's.
pub fn named_key(dir: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path_of(dir)?).map_err(|_| "signature: the snapshot carries no signature, and its profile asks for one".to_string())?;
    let sig = from_canonical(&bytes).map_err(|r| format!("signature: {}", r.0))?;
    sig.get("key").and_then(Value::as_str).map(String::from).ok_or_else(|| "signature: no key".into())
}

/// Give a platform its operator key under `base`, the folder that holds the store: the private key in
/// the signer role's folder, readable by its owner alone, and its public key where each node looks
/// for the key it trusts. Make the private key the first time, and keep it every time after. Refuse to
/// replace a trusted key that differs. Give the public key.
pub fn operator_key(base: &Path, platform: &str) -> Result<String, String> {
    if platform.is_empty() || !platform.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
        return Err(format!("{platform} is no platform's name"));
    }
    let key = base.join("signer").join(format!("{platform}.key"));
    let public = base.join("data").join("keys").join(format!("{platform}.pub"));
    if !key.exists() {
        keygen(&key)?;
    }
    let made = public_of(&key)?;
    if public.exists() {
        let held = read_public(&public)?;
        if held != made {
            return Err(format!("{} holds {held}, and the signer's key is {made}: the nodes trust another operator", public.display()));
        }
        return Ok(made);
    }
    std::fs::create_dir_all(public.parent().unwrap()).map_err(|e| e.to_string())?;
    std::fs::write(&public, format!("{made}\n")).map_err(|e| e.to_string())?;
    Ok(made)
}

/// The Ed25519 key pair in the file `key`, as its private seed and its public bytes, made there when the file is missing. The
/// public half sits beside it, in a `.pub` file. A member proves with it who it is to a member on
/// another node.
pub fn key_pair(key: &Path) -> Result<([u8; 32], [u8; 32]), String> {
    if !key.exists() {
        keygen(key)?;
    }
    let pair = signing_key(key)?;
    let public = key.with_extension("pub");
    if !public.exists() {
        std::fs::write(&public, format!("{}\n", hex(pair.verifying_key().as_bytes()))).map_err(|e| format!("{}: {e}", public.display()))?;
    }
    if public_bytes(&public)? != pair.verifying_key().to_bytes() {
        return Err(format!("{} is not the public half of {}", public.display(), key.display()));
    }
    Ok((pair.to_bytes(), pair.verifying_key().to_bytes()))
}

/// The 32 bytes a public key file holds.
pub fn public_bytes(pub_file: &Path) -> Result<[u8; 32], String> {
    unhex::<32>(&read_public(pub_file)?, "the public key")
}

/// Make a new private key in `key`, which only its owner may read. Refuse to replace one.
fn keygen(key: &Path) -> Result<(), String> {
    let mut seed = [0u8; 32];
    use std::io::Read;
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut seed)).map_err(|e| format!("no randomness: {e}"))?;
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if let Some(parent) = key.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(parent).map_err(|e| e.to_string())?;
    }
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(key).map_err(|e| format!("{}: {e}", key.display()))?;
    f.write_all(format!("{}\n", hex(&seed)).as_bytes()).map_err(|e| e.to_string())
}

fn signing_key(key_file: &Path) -> Result<SigningKey, String> {
    let text = std::fs::read_to_string(key_file).map_err(|e| format!("the private key {}: {e}", key_file.display()))?;
    Ok(SigningKey::from_bytes(&unhex::<32>(&text, "the private key")?))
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

/// Make a person's private key in `key`, and give its public half. Refuse to replace a key.
pub fn person_key(key: &Path) -> Result<String, String> {
    if key.exists() {
        return Err(format!("{} holds a key already, and a new one would end every signature it can make", key.display()));
    }
    keygen(key)?;
    public_of(key)
}

/// A person's signature over one statement, such as an approval. The same key and statement always give the same bytes.
pub fn sign_statement(key_file: &Path, statement: &str) -> Result<String, String> {
    Ok(hex(&signing_key(key_file)?.sign(statement.as_bytes()).to_bytes()))
}

/// Whether `signature` is the one that the holder of the public key `key` makes over `statement`.
pub fn check_statement(key: &str, signature: &str, statement: &str) -> Result<(), String> {
    let public = VerifyingKey::from_bytes(&unhex::<32>(key, "the public key")?).map_err(|e| format!("the public key: {e}"))?;
    let s = Signature::from_bytes(&unhex::<64>(signature, "the signature")?);
    public.verify_strict(statement.as_bytes(), &s).map_err(|_| "the signature does not hold".to_string())
}

fn identity_of(dir: &Path) -> Result<String, String> {
    Ok(crate::names::placed(dir)?.0)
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
        let root = b"{\"format\":\"test\",\"name\":\"local_unsigned.0:policy\"}";
        let dir = store.join("local_unsigned.0/genesis/releases/0/policy");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("root.json"), root).unwrap();
        dir
    }

    #[test]
    fn a_statement_holds_under_its_own_key_alone() {
        let t = std::env::temp_dir().join(format!("pgc-person-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        let (ann, ben) = (t.join("ann.key"), t.join("ben.key"));
        let (public, other) = (person_key(&ann).unwrap(), person_key(&ben).unwrap());
        assert!(person_key(&ann).unwrap_err().contains("holds a key already"));
        let signed = sign_statement(&ann, "approve shop CR_0 1a").unwrap();
        check_statement(&public, &signed, "approve shop CR_0 1a").unwrap();
        for (key, statement) in [(&public, "approve shop CR_1 1a"), (&public, "approve bank CR_0 1a"), (&other, "approve shop CR_0 1a")] {
            assert!(check_statement(key, &signed, statement).unwrap_err().contains("does not hold"));
        }
        std::fs::remove_dir_all(&t).unwrap();
    }

    #[test]
    fn signs_and_verifies_and_refuses_another_key() {
        let t = std::env::temp_dir().join(format!("pgc-sign-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        let dir = snapshot(&t.join("snapshots"));
        let (op, profile) = (t.join("signer/local_unsigned.key"), "platform::PPNP_LOCAL_UNSIGNED");
        assert!(trusted_beside(&dir, profile).unwrap_err().contains("holds no trusted key"));
        let public = operator_key(&t, "local_unsigned").unwrap();
        assert_eq!(operator_key(&t, "local_unsigned").unwrap(), public, "a second build keeps the key");
        assert_eq!(trusted_beside(&dir, profile).unwrap(), public);
        assert!(signer_key(&t.join("snapshots"), profile).unwrap().is_file() && keygen(&op).is_err());
        assert!(verify(&dir, &public).unwrap_err().contains("carries no signature"));
        sign(&dir, &op).unwrap();
        sign(&dir, &op).unwrap();
        assert_eq!(named_key(&dir).unwrap(), public);
        verify(&dir, &public).unwrap();
        let other = operator_key(&t.join("another"), "local_unsigned").unwrap();
        assert!(verify(&dir, &other).unwrap_err().contains("the verifier trusts"));
        assert!(sign(&dir, &t.join("another/signer/local_unsigned.key")).unwrap_err().contains("another key"));
        let at = path_of(&dir).unwrap();
        let forged = std::fs::read_to_string(&at).unwrap().replace(&public, &other);
        std::fs::write(&at, forged).unwrap();
        assert!(verify(&dir, &other).unwrap_err().contains("does not hold"));
        std::fs::write(t.join("data/keys/local_unsigned.pub"), format!("{other}\n")).unwrap();
        assert!(operator_key(&t, "local_unsigned").unwrap_err().contains("trust another operator"));
        std::fs::remove_dir_all(&t).unwrap();
    }
}
