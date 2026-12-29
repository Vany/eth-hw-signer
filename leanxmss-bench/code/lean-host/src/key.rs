//! The key the host signs against: the board's compiled-in test key and its tree, loaded from the cache; what the
//! board must produce, from upstream `lean_xmss::sign`.
use lean_core::{Message, Node, SIG_LEN};
use lean_xmss::internals::{pk_root, sig_chain_values, sig_path, sig_randomizer, wots_leaf};
use lean_xmss::{LeanXmssExpandedSecretKey, LeanXmssPublicKey, LeanXmssSignature};
use std::path::Path;

pub struct Key {
    pub pk: LeanXmssPublicKey,
    sk: LeanXmssExpandedSecretKey,
}

/// What the board must answer for message `m` at leaf `e`, all from upstream `sign`.
pub struct Expected {
    pub leaf_hash: Node,
    pub path: [Node; 32],
    pub signature: [u8; SIG_LEN],
}

impl Key {
    /// The key of `dir/tree.cache`. Public test key, never for use: its seed and `P | root` are the board's
    /// (`lean_core::SEED`, `lean_core::PUBLIC_KEY`), so the public key comes from a trusted place, as upstream asks.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let cache = std::fs::read(dir.join("tree.cache"))
            .map_err(|e| format!("{}: {e}", dir.join("tree.cache").display()))?;
        let pk = LeanXmssPublicKey::from_bytes(&lean_core::PUBLIC_KEY);
        let sk = LeanXmssExpandedSecretKey::from_cache_bytes(&lean_core::SEED, &pk, &cache)
            .ok_or_else(|| format!("{}: tree.cache is not the board's key's tree", dir.display()))?;
        Ok(Self { pk, sk })
    }

    /// The leaf hash (upstream `wots_leaf` of the chain values) and the path of upstream's signature, and its bytes.
    pub fn expected(&self, e: u32, m: &Message) -> Expected {
        let sig = lean_xmss::sign(&self.sk, m, e);
        let (pp, root) = (
            lean_xmss::internals::pk_public_param(&self.pk),
            pk_root(&self.pk),
        );
        let leaf_hash = wots_leaf(pp, root, e, m, sig_randomizer(&sig), sig_chain_values(&sig))
            .expect("upstream's signature verifies");
        Expected { leaf_hash, path: *sig_path(&sig), signature: sig.to_bytes() }
    }

    /// Whether `bytes` is a signature of `m` under the key.
    pub fn verifies(&self, bytes: &[u8; SIG_LEN], m: &Message) -> bool {
        lean_xmss::verify(&self.pk, m, &LeanXmssSignature::from_bytes(bytes))
    }
}

/// One line of `testdata/vectors.txt`, made by the checker: `SIG <leaf> <message hex> <signature hex>`.
#[cfg(test)]
pub(crate) struct Vector {
    pub leaf: u32,
    pub message: Message,
    pub signature: [u8; SIG_LEN],
}

#[cfg(test)]
pub(crate) mod testdata {
    use super::*;

    fn unhex(hex: &str) -> Option<Vec<u8>> {
        if hex.len() % 2 != 0 {
            return None;
        }
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
            .collect()
    }

    /// The 4 signatures of `lean-core/testdata/vectors.txt`, in the order of their messages `k = 0..3`.
    pub(crate) fn vectors() -> Vec<Vector> {
        let text = include_str!("../../lean-core/testdata/vectors.txt");
        text.lines()
            .map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let bytes = |i, n| unhex(fields[i]).filter(|v| v.len() == n).expect("hex of the right length");
                assert_eq!(fields[0], "SIG");
                Vector {
                    leaf: fields[1].parse().expect("leaf"),
                    message: bytes(2, 40).try_into().unwrap(),
                    signature: bytes(3, SIG_LEN).try_into().unwrap(),
                }
            })
            .collect()
    }

    /// The directory of the test key's tree.
    pub(crate) fn key_dir() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../key")
    }

    /// An empty directory of this test's own, next to the test binary (inside cargo's build directory).
    pub(crate) fn scratch_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::current_exe().unwrap().parent().unwrap().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        dir
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_sign_is_the_testdata() {
        let key = Key::load(&testdata::key_dir()).expect("the test key");
        let (pp, root) = (
            lean_xmss::internals::pk_public_param(&key.pk),
            pk_root(&key.pk),
        );
        for (k, vector) in testdata::vectors().iter().enumerate() {
            let e = crate::search::leaf(k as u32);
            let m = crate::search::message(k as u32);
            let expected = key.expected(e, &m);
            assert_eq!(expected.signature, vector.signature, "leaf {e}");
            assert_eq!(expected.signature[..4], e.to_be_bytes());
            assert!(key.verifies(&expected.signature, &m), "upstream verifies");
            let climbed = keccak256::path_fold(expected.leaf_hash, e as usize, &expected.path, |level, j, children| {
                lean_xmss::internals::node(pp, level, j as u32, children)
            });
            assert_eq!(climbed, *root, "leaf hash and path reach the root");
        }
    }

    #[test]
    fn a_flipped_bit_does_not_verify() {
        let key = Key::load(&testdata::key_dir()).expect("the test key");
        let vector = &testdata::vectors()[0];
        let mut flipped = vector.signature;
        flipped[4] ^= 1;
        assert!(key.verifies(&vector.signature, &vector.message));
        assert!(!key.verifies(&flipped, &vector.message));
    }

    #[test]
    fn a_cache_of_another_key_is_refused() {
        let dir = testdata::scratch_dir("other-key");
        std::fs::write(dir.join("tree.cache"), vec![0u8; 8 + 20 * (1 << 13)]).expect("a made-up cache");
        let refused = Key::load(&dir).map(|_| ()).unwrap_err();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(refused.contains("not the board's key"), "{refused}");
        let missing = Key::load(&dir).map(|_| ()).unwrap_err();
        assert!(missing.contains("tree.cache"), "{missing}");
    }
}
