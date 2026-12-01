//! Keys in a PKCS#11 token (a TPM through tpm2-pkcs11, an HSM, SoftHSM),
//! behind middleware's `SecureChip`: P-256 keys made on the token, private
//! halves sensitive and never extractable, signatures ECDSA over SHA-256 as
//! raw `r || s`. Nothing here can read a private key, and nothing offers to.
//!
//! A key lives in a slot (1..=255; slot 0 is the chip's own identity in the
//! trait's terms and is left alone): its objects are labelled
//! `equus-key-<slot>`.

use cryptoki::context::{CInitializeArgs, Pkcs11};
use cryptoki::error::{Error as CkError, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use middleware::secure_chip::{SecureChip, Slot};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// DER of the P-256 curve OID (prime256v1), CKA_EC_PARAMS.
const P256_PARAMS: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const LABEL_PREFIX: &str = "equus-key-";

#[derive(Debug)]
pub enum KeyError {
    Token(String),
    NoKey(u8),
    Exists(u8),
    Full,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::Token(m) => write!(f, "token: {m}"),
            KeyError::NoKey(s) => write!(f, "no key in slot {s}"),
            KeyError::Exists(s) => write!(f, "slot {s} already holds a key"),
            KeyError::Full => write!(f, "every slot (1..=255) holds a key"),
        }
    }
}

impl std::error::Error for KeyError {}

fn ck(op: &str, e: CkError) -> KeyError {
    KeyError::Token(format!("{op}: {e}"))
}

/// Which slots hold keys: not part of `SecureChip`, which asks per slot.
pub trait Inventory {
    fn slots_in_use(&mut self) -> Result<Vec<u8>, KeyError>;
}

/// A PKCS#11 token, logged in as the user for the life of the value.
pub struct Pkcs11Chip {
    session: Session,
    pub token: String,
}

impl Pkcs11Chip {
    /// Opens the token labelled `token` (or the only initialised one) and
    /// logs in with `pin`. With `so_pin` (and a label), a token that doesn't
    /// exist yet is first initialised in a free slot: SO PIN `so_pin`, user
    /// PIN `pin`. An existing token is never re-initialised.
    pub fn open(module: &Path, token: Option<&str>, pin: &str, so_pin: Option<&str>) -> Result<Self, KeyError> {
        let ctx = Pkcs11::new(module).map_err(|e| ck(&format!("loading {}", module.display()), e))?;
        match ctx.initialize(CInitializeArgs::OsThreads) {
            // Another context in this process already initialised the module.
            Ok(()) | Err(CkError::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
            Err(e) => return Err(ck("C_Initialize", e)),
        }
        let mut found = Self::labelled(&ctx, token)?;
        if found.is_empty() {
            if let (Some(label), Some(so)) = (token, so_pin) {
                Self::init_token(&ctx, label, so, pin)?;
                // SoftHSM renumbers its slots after an init: look again.
                found = Self::labelled(&ctx, token)?;
            }
        }
        let (slot, label) = match found.len() {
            1 => found.remove(0),
            0 => {
                return Err(KeyError::Token(match token {
                    Some(t) => format!("no initialised token labelled {t:?}"),
                    None => "no initialised token".into(),
                }))
            }
            _ => return Err(KeyError::Token("several initialised tokens; set EQUUS_PKCS11_TOKEN".into())),
        };
        let session = ctx.open_rw_session(slot).map_err(|e| ck("C_OpenSession", e))?;
        match session.login(UserType::User, Some(&AuthPin::new(pin.to_string()))) {
            Ok(()) | Err(CkError::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {}
            Err(e) => return Err(ck("C_Login", e)),
        }
        Ok(Pkcs11Chip { session, token: label })
    }

    /// The initialised tokens with label `token` (any, without one).
    fn labelled(ctx: &Pkcs11, token: Option<&str>) -> Result<Vec<(cryptoki::slot::Slot, String)>, KeyError> {
        let mut found = Vec::new();
        for slot in ctx.get_slots_with_initialized_token().map_err(|e| ck("C_GetSlotList", e))? {
            let label = ctx.get_token_info(slot).map_err(|e| ck("C_GetTokenInfo", e))?.label().to_string();
            if token.is_none_or(|t| t == label) {
                found.push((slot, label));
            }
        }
        Ok(found)
    }

    /// Initialises the first uninitialised token as `label` and sets its user PIN.
    fn init_token(ctx: &Pkcs11, label: &str, so_pin: &str, pin: &str) -> Result<(), KeyError> {
        let mut free = None;
        for slot in ctx.get_slots_with_token().map_err(|e| ck("C_GetSlotList", e))? {
            if !ctx.get_token_info(slot).map_err(|e| ck("C_GetTokenInfo", e))?.token_initialized() {
                free = Some(slot);
                break;
            }
        }
        let slot = free
            .ok_or_else(|| KeyError::Token(format!("no token labelled {label:?} and no free slot to initialise one")))?;
        let so = AuthPin::new(so_pin.to_string());
        ctx.init_token(slot, &so, label).map_err(|e| ck("C_InitToken", e))?;
        let session = ctx.open_rw_session(slot).map_err(|e| ck("C_OpenSession", e))?;
        session.login(UserType::So, Some(&so)).map_err(|e| ck("C_Login (SO)", e))?;
        session.init_pin(&AuthPin::new(pin.to_string())).map_err(|e| ck("C_InitPIN", e))?;
        session.logout().map_err(|e| ck("C_Logout", e))?;
        Ok(())
    }

    fn label(slot: Slot) -> String {
        format!("{LABEL_PREFIX}{}", slot.0)
    }

    fn find(&self, class: ObjectClass, slot: Slot) -> Result<Option<ObjectHandle>, KeyError> {
        let found = self
            .session
            .find_objects(&[Attribute::Class(class), Attribute::Label(Self::label(slot).into())])
            .map_err(|e| ck("C_FindObjects", e))?;
        match found.as_slice() {
            [] => Ok(None),
            [one] => Ok(Some(*one)),
            _ => Err(KeyError::Token(format!("several objects labelled {}", Self::label(slot)))),
        }
    }
}

/// An EC point as tokens store it (CKA_EC_POINT: DER OCTET STRING around
/// the uncompressed point, or the bare point) as a P-256 public key.
fn parse_point(bytes: &[u8]) -> Result<p256::PublicKey, KeyError> {
    let raw = match bytes {
        [0x04, 0x41, rest @ ..] if rest.len() == 65 => rest,
        _ if bytes.len() == 65 && bytes[0] == 0x04 => bytes,
        _ => return Err(KeyError::Token(format!("CKA_EC_POINT of {} bytes is not a P-256 point", bytes.len()))),
    };
    p256::PublicKey::from_sec1_bytes(raw).map_err(|_| KeyError::Token("CKA_EC_POINT is not on P-256".into()))
}

impl SecureChip for Pkcs11Chip {
    type Error = KeyError;

    fn has_key(&mut self, slot: Slot) -> Result<bool, KeyError> {
        Ok(self.find(ObjectClass::PRIVATE_KEY, slot)?.is_some())
    }

    fn generate_key(&mut self, slot: Slot) -> Result<(), KeyError> {
        let label = Self::label(slot);
        let used = self
            .session
            .find_objects(&[Attribute::Label(label.clone().into())])
            .map_err(|e| ck("C_FindObjects", e))?;
        if !used.is_empty() {
            return Err(KeyError::Exists(slot.0));
        }
        let id = label.as_bytes().to_vec();
        let public = [
            Attribute::Token(true),
            Attribute::Verify(true),
            Attribute::EcParams(P256_PARAMS.to_vec()),
            Attribute::Label(label.clone().into()),
            Attribute::Id(id.clone()),
        ];
        let private = [
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Sign(true),
            Attribute::Label(label.into()),
            Attribute::Id(id),
        ];
        self.session
            .generate_key_pair(&Mechanism::EccKeyPairGen, &public, &private)
            .map_err(|e| ck("C_GenerateKeyPair", e))?;
        Ok(())
    }

    fn public_key(&mut self, slot: Slot) -> Result<[u8; 33], KeyError> {
        let h = self.find(ObjectClass::PUBLIC_KEY, slot)?.ok_or(KeyError::NoKey(slot.0))?;
        let attrs = self
            .session
            .get_attributes(h, &[AttributeType::KeyType, AttributeType::EcParams, AttributeType::EcPoint])
            .map_err(|e| ck("C_GetAttributeValue", e))?;
        let (mut kt, mut params, mut point) = (None, None, None);
        for a in attrs {
            match a {
                Attribute::KeyType(t) => kt = Some(t),
                Attribute::EcParams(p) => params = Some(p),
                Attribute::EcPoint(p) => point = Some(p),
                _ => {}
            }
        }
        if kt != Some(KeyType::EC) || params.as_deref() != Some(&P256_PARAMS[..]) {
            return Err(KeyError::Token(format!("{} is not a P-256 key", Self::label(slot))));
        }
        let point = point.ok_or_else(|| KeyError::Token("the public key has no CKA_EC_POINT".into()))?;
        let key = parse_point(&point)?;
        let mut out = [0u8; 33];
        out.copy_from_slice(p256::EncodedPoint::from(key).compress().as_bytes());
        Ok(out)
    }

    fn sign(&mut self, slot: Slot, message: &[u8]) -> Result<[u8; 64], KeyError> {
        let h = self.find(ObjectClass::PRIVATE_KEY, slot)?.ok_or(KeyError::NoKey(slot.0))?;
        let digest = Sha256::digest(message);
        let sig = self.session.sign(&Mechanism::Ecdsa, h, &digest).map_err(|e| ck("C_Sign", e))?;
        sig.as_slice()
            .try_into()
            .map_err(|_| KeyError::Token(format!("C_Sign returned {} bytes, not r||s", sig.len())))
    }
}

impl Inventory for Pkcs11Chip {
    fn slots_in_use(&mut self) -> Result<Vec<u8>, KeyError> {
        let objs = self
            .session
            .find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY)])
            .map_err(|e| ck("C_FindObjects", e))?;
        let mut slots = Vec::new();
        for o in objs {
            let attrs = self.session.get_attributes(o, &[AttributeType::Label]).map_err(|e| ck("C_GetAttributeValue", e))?;
            for a in attrs {
                if let Attribute::Label(l) = a {
                    let l = String::from_utf8_lossy(&l).trim_end().to_string();
                    if let Some(n) = l.strip_prefix(LABEL_PREFIX).and_then(|n| n.parse::<u8>().ok()) {
                        slots.push(n);
                    }
                }
            }
        }
        slots.sort_unstable();
        slots.dedup();
        Ok(slots)
    }
}

/// What the server needs of a chip, object-safe: `SecureChip` plus the
/// inventory, errors as `KeyError`.
pub trait Chip: Send {
    #[cfg_attr(not(test), allow(dead_code))]
    fn has_key(&mut self, slot: u8) -> Result<bool, KeyError>;
    fn generate_key(&mut self, slot: u8) -> Result<(), KeyError>;
    fn public_key(&mut self, slot: u8) -> Result<[u8; 33], KeyError>;
    fn sign(&mut self, slot: u8, message: &[u8]) -> Result<[u8; 64], KeyError>;
    fn slots_in_use(&mut self) -> Result<Vec<u8>, KeyError>;
}

impl<C> Chip for C
where
    C: SecureChip<Error = KeyError> + Inventory + Send,
{
    fn has_key(&mut self, slot: u8) -> Result<bool, KeyError> {
        SecureChip::has_key(self, Slot(slot))
    }
    fn generate_key(&mut self, slot: u8) -> Result<(), KeyError> {
        SecureChip::generate_key(self, Slot(slot))
    }
    fn public_key(&mut self, slot: u8) -> Result<[u8; 33], KeyError> {
        SecureChip::public_key(self, Slot(slot))
    }
    fn sign(&mut self, slot: u8, message: &[u8]) -> Result<[u8; 64], KeyError> {
        SecureChip::sign(self, Slot(slot), message)
    }
    fn slots_in_use(&mut self) -> Result<Vec<u8>, KeyError> {
        Inventory::slots_in_use(self)
    }
}

/// The chip, shared: one call at a time, off the async threads.
pub struct KeyStore {
    chip: Mutex<Box<dyn Chip>>,
    pub token: String,
}

impl KeyStore {
    pub fn new(chip: Box<dyn Chip>, token: String) -> Arc<Self> {
        Arc::new(KeyStore { chip: Mutex::new(chip), token })
    }

    pub async fn run<T, F>(self: &Arc<Self>, f: F) -> Result<T, KeyError>
    where
        T: Send + 'static,
        F: FnOnce(&mut dyn Chip) -> Result<T, KeyError> + Send + 'static,
    {
        let me = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut g = me.chip.lock().unwrap_or_else(|p| p.into_inner());
            f(g.as_mut())
        })
        .await
        .map_err(|e| KeyError::Token(format!("worker: {e}")))?
    }

    /// The first free slot from 1, made into a key.
    pub fn generate_next(chip: &mut dyn Chip) -> Result<u8, KeyError> {
        let used = chip.slots_in_use()?;
        let slot = (1..=255u8).find(|s| !used.contains(s)).ok_or(KeyError::Full)?;
        chip.generate_key(slot)?;
        Ok(slot)
    }
}

/// An in-memory chip for tests only; the server itself opens a token.
#[cfg(test)]
pub mod fake {
    use super::*;
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use std::collections::BTreeMap;

    #[derive(Default)]
    pub struct FakeChip {
        pub keys: BTreeMap<u8, SigningKey>,
    }

    impl SecureChip for FakeChip {
        type Error = KeyError;
        fn has_key(&mut self, slot: Slot) -> Result<bool, KeyError> {
            Ok(self.keys.contains_key(&slot.0))
        }
        fn generate_key(&mut self, slot: Slot) -> Result<(), KeyError> {
            if self.keys.contains_key(&slot.0) {
                return Err(KeyError::Exists(slot.0));
            }
            self.keys.insert(slot.0, SigningKey::random(&mut rand::rngs::OsRng));
            Ok(())
        }
        fn public_key(&mut self, slot: Slot) -> Result<[u8; 33], KeyError> {
            let k = self.keys.get(&slot.0).ok_or(KeyError::NoKey(slot.0))?;
            Ok(k.verifying_key().to_encoded_point(true).as_bytes().try_into().unwrap())
        }
        fn sign(&mut self, slot: Slot, message: &[u8]) -> Result<[u8; 64], KeyError> {
            let k = self.keys.get(&slot.0).ok_or(KeyError::NoKey(slot.0))?;
            let s: Signature = k.sign(message);
            Ok(s.to_bytes().into())
        }
    }

    impl Inventory for FakeChip {
        fn slots_in_use(&mut self) -> Result<Vec<u8>, KeyError> {
            Ok(self.keys.keys().copied().collect())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ec_points_parse_wrapped_or_bare() {
        let k = p256::SecretKey::random(&mut rand::rngs::OsRng).public_key();
        let bare = p256::EncodedPoint::from(k).as_bytes().to_vec();
        let mut wrapped = vec![0x04, 0x41];
        wrapped.extend_from_slice(&bare);
        assert_eq!(parse_point(&bare).unwrap(), k);
        assert_eq!(parse_point(&wrapped).unwrap(), k);
        assert!(parse_point(&bare[..64]).is_err());
        assert!(parse_point(&[0x04; 65]).is_err(), "not on the curve");
    }

    #[test]
    fn slots_are_taken_from_1_upwards() {
        let mut c = fake::FakeChip::default();
        assert_eq!(KeyStore::generate_next(&mut c).unwrap(), 1);
        assert_eq!(KeyStore::generate_next(&mut c).unwrap(), 2);
        c.keys.remove(&1);
        assert_eq!(KeyStore::generate_next(&mut c).unwrap(), 1);
    }

    /// The PKCS#11 tests share one module in this process, and dropping a
    /// context finalises the module for all of them: one at a time.
    static PKCS11: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Against the same module (SoftHSM): with an SO PIN, a label that has
    /// no token yet is initialised once, and opened again rather than
    /// initialised a second time.
    #[test]
    fn pkcs11_token_is_initialised_once_with_an_so_pin() {
        let Ok(module) = std::env::var("EQUUS_TEST_PKCS11_MODULE") else {
            eprintln!("skipped: EQUUS_TEST_PKCS11_MODULE not set");
            return;
        };
        let _one = PKCS11.lock().unwrap_or_else(|e| e.into_inner());
        let module = Path::new(&module);
        let label = format!("auto-{}", std::process::id());
        let mut first = Pkcs11Chip::open(module, Some(&label), "4321", Some("8765")).unwrap();
        assert_eq!(first.token, label);
        let slot = KeyStore::generate_next(&mut first).unwrap();
        drop(first);
        // Again with the SO PIN: the same token, its key still there.
        let mut again = Pkcs11Chip::open(module, Some(&label), "4321", Some("8765")).unwrap();
        assert!(Chip::has_key(&mut again, slot).unwrap());
        drop(again);
        // Without the SO PIN the label opens too, and open refuses a label
        // that more than one token carries: so there is exactly one.
        Pkcs11Chip::open(module, Some(&label), "4321", None).expect("exactly one token labelled so");
        // Without an SO PIN an unknown label is still an error.
        assert!(Pkcs11Chip::open(module, Some("no-such-token"), "4321", None).is_err());
    }

    /// Against a real PKCS#11 module (SoftHSM, say): set
    /// EQUUS_TEST_PKCS11_MODULE, _TOKEN and _PIN to an initialised token.
    #[test]
    fn pkcs11_token_makes_signs_and_lists_keys() {
        let Ok(module) = std::env::var("EQUUS_TEST_PKCS11_MODULE") else {
            eprintln!("skipped: EQUUS_TEST_PKCS11_MODULE not set");
            return;
        };
        let _one = PKCS11.lock().unwrap_or_else(|e| e.into_inner());
        let token = std::env::var("EQUUS_TEST_PKCS11_TOKEN").ok();
        let pin = std::env::var("EQUUS_TEST_PKCS11_PIN").unwrap_or_else(|_| "1234".into());
        let mut chip = Pkcs11Chip::open(Path::new(&module), token.as_deref(), &pin, None).unwrap();
        let slot = KeyStore::generate_next(&mut chip).unwrap();
        assert!(Chip::has_key(&mut chip, slot).unwrap());
        assert!(matches!(Chip::generate_key(&mut chip, slot), Err(KeyError::Exists(_))));
        let public = Chip::public_key(&mut chip, slot).unwrap();
        let sig = Chip::sign(&mut chip, slot, b"hello").unwrap();
        use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
        let vk = VerifyingKey::from_sec1_bytes(&public).unwrap();
        vk.verify(b"hello", &Signature::from_slice(&sig).unwrap()).unwrap();
        assert!(Chip::slots_in_use(&mut chip).unwrap().contains(&slot));
    }
}
