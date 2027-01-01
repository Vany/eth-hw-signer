//! The test doubles this image really runs with. Neither is what the product needs; each says what it is not.
use keccak256::{shake256, wipe};
use solo_api::records::{KeyItem, SealedSecret};
use solo_api::seams::{AdminCheck, Secret, Vault};
use solo_api::PublicKey;

/// The test admin check: exactly the empty authorization passes. Not a check of a signature: anyone on the wire is the admin.
pub struct TestAdmin;

impl AdminCheck for TestAdmin {
    fn verify(&self, _admin_hash: &[u8; 32], _signed: &[u8], authorization: &[u8]) -> bool {
        authorization.is_empty()
    }
}

/// The test vault: `plain XOR K`, bound to the key, the purpose and the generation by a public tag.
/// Not protection: `K` comes from what the item holds in the clear, so whoever reads the flash has every secret.
pub struct TestVault;

const KEY_TAG: &[u8] = b"solo test vault, no protection";
const TAG_TAG: &[u8] = b"solo test tag";
const TAG_LEN: usize = 28;

/// 32 bytes of `SHAKE256("solo test vault, no protection" | which | P | root | generation)`.
fn key(which: Secret, pubkey: &PublicKey, generation: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    shake256(&[KEY_TAG, &[which as u8], &pubkey.p, &pubkey.root, &generation.to_be_bytes()], &mut key);
    key
}

/// `SHAKE256("solo test tag" | K | plain)`; its first 28 bytes are the tag.
fn tag(key: &[u8; 32], plain: &[u8; 32]) -> [u8; 32] {
    let mut tag = [0u8; 32];
    shake256(&[TAG_TAG, key, plain], &mut tag);
    tag
}

impl Vault for TestVault {
    /// `plain XOR K` (32) | generation (4, big endian) | tag (28).
    fn seal(&mut self, which: Secret, pubkey: &PublicKey, generation: u32, plain: &[u8; 32]) -> Option<SealedSecret> {
        let key = key(which, pubkey, generation);
        let tag = tag(&key, plain);
        let mut sealed = [0u8; 64];
        sealed[..32].copy_from_slice(&core::array::from_fn::<u8, 32, _>(|i| plain[i] ^ key[i]));
        sealed[32..36].copy_from_slice(&generation.to_be_bytes());
        sealed[36..].copy_from_slice(&tag[..TAG_LEN]);
        Some(sealed)
    }

    /// The generation from the sealed bytes; the tag over all 28 bytes before any verdict.
    fn open(&self, item: &KeyItem, which: Secret, f: &mut dyn FnMut(&[u8; 32])) -> bool {
        let sealed = match which {
            Secret::Seed => &item.sealed_seed,
            Secret::Prf => &item.sealed_prf,
            Secret::Vrf => &item.sealed_vrf,
        };
        let generation = u32::from_be_bytes(core::array::from_fn(|i| sealed[32 + i]));
        let mut key = key(which, &item.pubkey, generation);
        let mut plain = core::array::from_fn::<u8, 32, _>(|i| sealed[i] ^ key[i]);
        let tag = tag(&key, &plain);
        let mut differs = 0u8;
        for i in 0..TAG_LEN {
            differs |= tag[i] ^ sealed[36 + i];
        }
        let opens = differs == 0;
        if opens {
            f(&plain);
        }
        wipe(&mut plain);
        wipe(&mut key);
        opens
    }
}
