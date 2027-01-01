//! A vault that stores secrets XORed with a constant, sealed to the key's `P` and a generation. A test can make
//! the unsealing of one secret fail.
use super::*;
use solo_api::records::*;
use solo_api::seams::Secret;
use solo_api::PublicKey;
use std::cell::RefCell;

const XOR: u8 = 0x5A;

#[derive(Default)]
pub struct VaultInner {
    /// `open` fails for this secret.
    pub fail: Option<Secret>,
    /// `seal` fails.
    pub fail_seal: bool,
}

/// What a test holds.
#[derive(Clone, Default)]
pub struct VaultHandle(Rc<RefCell<VaultInner>>);

impl VaultHandle {
    pub fn fail(&self, which: Secret) {
        self.0.borrow_mut().fail = Some(which);
    }

    pub fn fail_seal(&self) {
        self.0.borrow_mut().fail_seal = true;
    }
}

/// The vault the platform brings.
pub struct Vault {
    inner: VaultHandle,
    events: Events,
}

impl Vault {
    pub fn new(inner: VaultHandle, events: Events) -> Self {
        Self { inner, events }
    }
}

impl solo_api::seams::Vault for Vault {
    fn open(&self, item: &KeyItem, which: Secret, f: &mut dyn FnMut(&[u8; 32])) -> bool {
        self.events.log(format!("open {which:?}"));
        let sealed = match which {
            Secret::Seed => item.sealed_seed,
            Secret::Prf => item.sealed_prf,
            Secret::Vrf => item.sealed_vrf,
        };
        if self.inner.0.borrow().fail == Some(which) || sealed[32..52] != item.pubkey.p {
            return false;
        }
        let plain = core::array::from_fn(|i| sealed[i] ^ XOR);
        f(&plain);
        true
    }

    fn seal(&mut self, which: Secret, pubkey: &PublicKey, generation: u32, plain: &[u8; 32]) -> Option<SealedSecret> {
        self.events.log(format!("seal {which:?}"));
        if std::mem::take(&mut self.inner.0.borrow_mut().fail_seal) {
            return None;
        }
        let mut sealed = [0u8; 64];
        sealed[..32].copy_from_slice(&plain.map(|b| b ^ XOR));
        sealed[32..52].copy_from_slice(&pubkey.p);
        sealed[52..56].copy_from_slice(&generation.to_be_bytes());
        sealed[56] = which as u8;
        Some(sealed)
    }
}
