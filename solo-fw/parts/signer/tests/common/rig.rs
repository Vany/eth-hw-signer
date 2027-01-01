//! The rig: a platform of doubles around one signer, and the host's side of the wire (Begin, the grind, Finish).
use super::*;
use solo_api::records::*;
use solo_api::seams::{BoardState, Duties as DutiesSeam, Secret, Vault as VaultSeam};
use solo_api::wire::{Begin, Begun, Finish, KeyStatus, Writer, ADMIN, BEGIN, FINISH, KEY_STATUS, MAX_PAYLOAD, MAX_REPLY};
use solo_api::*;
use solo_signer::{Parts, Signer};

/// The tick at the start.
pub const T0: u64 = 1_000_000;
/// The depth of every test key.
pub const B: u8 = 21;
/// The leaf range of a rig key: the first 2^20 leaves of the tree's upper half, up to `2^b`.
pub const RANGE: LeafRange = LeafRange { lo: GENERAL_START, hi: 1 << 21 };
/// The test network: not mainnet.
pub const NETWORK: Network = Network { genesis_validators_root: [3; 32], chain_id: 1, genesis_time: 0 };

/// What Begin or Finish answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    Begun(Begun),
    Signed { signature: [u8; SIG_LEN], reveal: Option<VrfProof> },
}

/// A finished signature as the host sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    pub e: u32,
    pub r0: Node,
    pub m: Message,
    pub c: u32,
    pub signature: [u8; SIG_LEN],
    pub reveal: Option<VrfProof>,
}

fn parse_reply(bytes: &[u8]) -> Reply {
    let Some((tag, rest)) = bytes.split_first() else { panic!("an empty reply") };
    match *tag {
        wire::BEGUN => Reply::Begun(Begun::read(rest).expect("a Begun")),
        wire::SIGNED if rest.len() == SIG_LEN || rest.len() == SIG_LEN + wire::REVEAL_LEN => {
            let (signature, tail) = rest.split_at(SIG_LEN);
            let reveal = (tail.len() == wire::REVEAL_LEN).then(|| {
                core::array::from_fn(|i| tail[40 * i..40 * i + 40].try_into().expect("40 bytes"))
            });
            Reply::Signed { signature: signature.try_into().expect("2264 bytes"), reveal }
        }
        _ => panic!("not a reply: {bytes:02x?}"),
    }
}

/// The rig: the signer and a handle to every double.
pub struct Rig {
    pub signer: Signer<TestPlatform>,
    pub store: StoreHandle,
    pub lean: LeanHandle,
    pub vault: VaultHandle,
    pub tick: TickHandle,
    pub entropy: EntropyHandle,
    pub admin: AdminHandle,
    pub events: Events,
    /// The key's tree, by slot.
    pub trees: Vec<Tree>,
    vrf_seeds: Vec<[u8; 32]>,
    reply: [u8; MAX_REPLY],
}

/// What `Tombstone::pubkey_hash` says: SHAKE256 of `P | root`, the first 32 bytes.
pub fn pubkey_hash(pk: &PublicKey) -> [u8; 32] {
    let mut hash = [0u8; 32];
    keccak256::shake256(&[&pk.p, &pk.root], &mut hash);
    hash
}

/// The tombstone of the key in slot `key`: the floors of a key that signed nothing, at its range's `lo`.
pub fn tombstone(key: KeyId, s_in: u64) -> Tombstone {
    Tombstone { pubkey_hash: [key; 32], s_in, slot: Some(key), next_leaf: RANGE.lo, marks: Marks::default() }
}

/// Those of the first `keys` slots, under the hash of each tree's public key: key k has `s_in` = `S_IN + k`.
pub fn tombstones(trees: &[Tree]) -> [Option<Tombstone>; K_TOMB] {
    core::array::from_fn(|k| trees.get(k).map(|tree| Tombstone { pubkey_hash: pubkey_hash(&tree.pubkey()), ..tombstone(k as KeyId, S_IN + k as u64) }))
}
pub const S_IN: u64 = 50;

/// The test network's VRF seed of key `key`.
pub fn vrf_seed(key: KeyId) -> [u8; 32] {
    [100 + key; 32]
}


impl Rig {
    /// A ready board with `keys` keys, each in a tree of its own (seed `1..=keys`), the tick at `T0`.
    pub fn new(keys: u8) -> Self {
        Self::with(keys, |_| {})
    }

    /// As `new`, after `setup` has had its way with the store before the signer is built.
    pub fn with(keys: u8, setup: impl FnOnce(&StoreHandle)) -> Self {
        Self::build(BoardState::Ready, keys, setup)
    }

    /// A board that awaits provisioning.
    pub fn unprovisioned() -> Self {
        Self::build(BoardState::AwaitProvisioning, 0, |_| {})
    }

    pub fn build(state: BoardState, keys: u8, setup: impl FnOnce(&StoreHandle)) -> Self {
        let events = Events::default();
        let store = StoreHandle::new(state);
        let (tick, entropy, admin, vault, lean) = (TickHandle::default(), EntropyHandle::default(), AdminHandle::default(), VaultHandle::default(), LeanHandle::default());
        tick.set(T0);
        let mut vault_double = Vault::new(vault.clone(), events.clone());
        // Even a board without keys has a tree, for the path of a request about a key it hasn't got.
        let trees = (1..=keys.max(1)).map(|k| Tree::new([k; 32])).collect::<Vec<_>>();
        if state == BoardState::Ready {
            store.set_board(BoardRecord { tombstones: tombstones(&trees[..usize::from(keys)]), schedule: schedule(), ceilings: [CEILING; K_MAX] });
        }
        let vrf_seeds: Vec<[u8; 32]> = (0..keys.max(1)).map(vrf_seed).collect();
        for (k, tree) in trees.iter().enumerate().take(usize::from(keys)) {
            let (pubkey, generation) = (tree.pubkey(), 3);
            let seal = |vault: &mut Vault, which, plain: &[u8; 32]| vault.seal(which, &pubkey, generation, plain).expect("sealed");
            let item = KeyItem {
                pubkey,
                b: B,
                range: RANGE,
                vrf_root: vrf_root(&vrf_seeds[k]),
                network: NETWORK,
                sealed_seed: seal(&mut vault_double, Secret::Seed, &tree.seed),
                sealed_prf: seal(&mut vault_double, Secret::Prf, &prf_of(&tree.seed, B)),
                sealed_vrf: seal(&mut vault_double, Secret::Vrf, &vrf_seeds[k]),
            };
            // The key's fee recipient is set, at unix second 1: the present tests keep their meaning.
            store.put(k as KeyId, item, KeyRecord { fee: Some(FEE), fee_at: 1, ..KeyRecord::new(RANGE.lo) });
        }
        setup(&store);
        let signer = Signer::new(Parts {
            store: Store::new(store.clone(), events.clone()),
            lean: Lean::new(lean.clone(), events.clone()),
            duties: Duties::new(events.clone()),
            vault: vault_double,
            admin: AdminDouble::new(admin.clone()),
            tick: TickDouble::new(tick.clone()),
            entropy: EntropyDouble::new(entropy.clone()),
        });
        Self { signer, store, lean, vault, tick, entropy, admin, events, trees, vrf_seeds, reply: [0; MAX_REPLY] }
    }

    /// A restart: the parts stay, the RAM goes.
    pub fn restart(self) -> Self {
        let Self { signer, store, lean, vault, tick, entropy, admin, events, trees, vrf_seeds, reply } = self;
        let signer = Signer::new(signer.into_parts());
        Self { signer, store, lean, vault, tick, entropy, admin, events, trees, vrf_seeds, reply }
    }

    /// One request; `reply` is logged. Gives the answer and the whole reply buffer as it was left.
    pub fn call_raw(&mut self, cmd: u8, payload: &[u8]) -> (Result<usize, Refusal>, [u8; MAX_REPLY]) {
        self.reply = [0; MAX_REPLY];
        let answer = self.signer.handle(cmd, payload, &mut self.reply);
        self.events.log("reply");
        (answer, self.reply)
    }

    /// One request; `reply` is logged.
    pub fn call(&mut self, cmd: u8, payload: &[u8]) -> Result<Vec<u8>, Refusal> {
        self.call_raw(cmd, payload).0.map(|n| self.reply[..n].to_vec())
    }

    /// The bytes of a Finish request.
    pub fn finish_payload(&self, key: KeyId, e: u32, m: &Message, c: u32) -> Vec<u8> {
        let mut buf = vec![0u8; MAX_PAYLOAD];
        let mut w = Writer::new(&mut buf);
        Finish { key, e, m: *m, c }.write(&mut w).expect("fits");
        let len = w.len;
        buf.truncate(len);
        buf
    }

    pub fn key_status(&mut self, key: KeyId) -> Result<KeyStatus, Refusal> {
        self.call(KEY_STATUS, &[key]).and_then(|bytes| KeyStatus::read(&bytes).ok_or(Refusal::BadFrame))
    }

    pub fn nonce(&mut self) -> Result<[u8; 32], Refusal> {
        self.call(wire::NONCE, &[]).and_then(|bytes| bytes.try_into().map_err(|_| Refusal::BadFrame))
    }

    /// A fresh nonce, then the act signed at the board's last order's time, under the authorization the double accepts.
    pub fn admin_act(&mut self, act: &wire::Act) -> Result<(), Refusal> {
        self.admin_act_at(act, self.signer.last_order())
    }

    /// A fresh nonce, then the act signed at `signed_at`.
    pub fn admin_act_at(&mut self, act: &wire::Act, signed_at: u64) -> Result<(), Refusal> {
        let nonce = self.nonce()?;
        self.admin_at(&nonce, act, &self.admin.good(), signed_at)
    }

    /// The act under `nonce`, signed at the board's last order's time.
    pub fn admin(&mut self, nonce: &[u8; 32], act: &wire::Act, authorization: &[u8]) -> Result<(), Refusal> {
        self.admin_at(nonce, act, authorization, self.signer.last_order())
    }

    pub fn admin_at(&mut self, nonce: &[u8; 32], act: &wire::Act, authorization: &[u8], signed_at: u64) -> Result<(), Refusal> {
        let board_id = match (self.store.picture().state, self.store.identity()) {
            (BoardState::AwaitProvisioning, _) | (_, None) => [0; 32],
            (_, Some(identity)) => identity.board_id,
        };
        self.admin_on_at(nonce, &board_id, act, authorization, signed_at)
    }

    pub fn admin_on(&mut self, nonce: &[u8; 32], board_id: &[u8; 32], act: &wire::Act, authorization: &[u8]) -> Result<(), Refusal> {
        self.admin_on_at(nonce, board_id, act, authorization, self.signer.last_order())
    }

    pub fn admin_on_at(&mut self, nonce: &[u8; 32], board_id: &[u8; 32], act: &wire::Act, authorization: &[u8], signed_at: u64) -> Result<(), Refusal> {
        let mut buf = [0u8; MAX_PAYLOAD];
        let mut w = Writer::new(&mut buf);
        wire::Admin::write_signed(nonce, board_id, signed_at, act, &mut w).expect("fits");
        w.put(authorization).expect("fits");
        let len = w.len;
        self.call(ADMIN, &buf[..len]).map(|_| ())
    }

    /// BEGIN for `key`, with the path of leaf `e` of the key's tree.
    pub fn begin_at(&mut self, key: KeyId, kind: u8, body: &[u8], e: u32) -> Result<Reply, Refusal> {
        // A key without a tree gets key 0's path: the board must say why before it looks at it.
        let tree = self.trees.get(usize::from(key)).unwrap_or(&self.trees[0]);
        let begin = Begin { key, kind, leaf: tree.leaf(e - GENERAL_START), path: tree.path(e - GENERAL_START), body };
        let mut buf = [0u8; MAX_PAYLOAD];
        let mut w = Writer::new(&mut buf);
        begin.write(&mut w).expect("fits");
        let len = w.len;
        self.call(BEGIN, &buf[..len]).map(|b| parse_reply(&b))
    }

    /// BEGIN for key 0 at leaf `e`, with the path the test gives.
    pub fn begin_with(&mut self, kind: u8, body: &[u8], path: [Node; H]) -> Result<Reply, Refusal> {
        // The leaf hash is zero: the board refuses before it looks at it.
        let begin = Begin { key: 0, kind, leaf: [0; N], path, body };
        let mut buf = [0u8; MAX_PAYLOAD];
        let mut w = Writer::new(&mut buf);
        begin.write(&mut w).expect("fits");
        let len = w.len;
        self.call(BEGIN, &buf[..len]).map(|b| parse_reply(&b))
    }

    /// BEGIN for `key` at the key's next leaf.
    pub fn begin_key(&mut self, key: KeyId, kind: u8, body: &[u8]) -> Result<Reply, Refusal> {
        let e = self.store.record(key).map_or(GENERAL_START, |r| r.next_leaf);
        self.begin_at(key, kind, body, e)
    }

    /// BEGIN for key 0 at its next leaf.
    pub fn begin(&mut self, kind: u8, body: &[u8]) -> Result<Reply, Refusal> {
        self.begin_key(0, kind, body)
    }

    pub fn finish(&mut self, key: KeyId, e: u32, m: &Message, c: u32) -> Result<Reply, Refusal> {
        self.call(FINISH, &self.finish_payload(key, e, m, c)).map(|b| parse_reply(&b))
    }

    /// The first randomizer of `m` at `e`, by upstream's formula.
    pub fn r0_of(&self, key: KeyId, m: &Message, e: u32) -> Node {
        r0_of(&self.trees[usize::from(key)].seed, B, m, e)
    }

    /// The host's grind: the least counter whose `R0 + c` makes the digest a codeword.
    pub fn grind(&self, key: KeyId, e: u32, m: &Message, r0: &Node) -> u32 {
        grind(&self.trees[usize::from(key)].pubkey(), m, e, r0)
    }

    /// Begin and the host's grind: an open entry for `body`, ready for Finish.
    pub fn open(&mut self, body: &[u8]) -> (Begun, u32) {
        self.open_as(0, body)
    }

    /// As `open`, for a duty of `kind`.
    pub fn open_as(&mut self, kind: u8, body: &[u8]) -> (Begun, u32) {
        let Reply::Begun(begun) = self.begin(kind, body).expect("begun") else { panic!("not begun") };
        let c = self.grind(0, begun.e, &begun.m, &begun.r0);
        (begun, c)
    }

    /// A counter that isn't a codeword's.
    pub fn bad_c(c: u32) -> u32 {
        if c > 0 { c - 1 } else { c + 1 }
    }

    /// BEGIN, the grind, FINISH: a whole signature of `body` at the key's next leaf.
    pub fn sign(&mut self, kind: u8, body: &[u8]) -> Signed {
        self.sign_key(0, kind, body)
    }

    pub fn sign_key(&mut self, key: KeyId, kind: u8, body: &[u8]) -> Signed {
        let e = self.store.record(key).expect("a key in the slot").next_leaf;
        let Reply::Begun(begun) = self.begin_at(key, kind, body, e).expect("begun") else { panic!("not begun") };
        let c = self.grind(key, begun.e, &begun.m, &begun.r0);
        let Reply::Signed { signature, reveal } = self.finish(key, begun.e, &begun.m, c).expect("signed") else { panic!("not signed") };
        Signed { e: begun.e, r0: begun.r0, m: begun.m, c, signature, reveal }
    }

    /// The message a duty signs, by the duties double, outside the event list.
    pub fn message(&self, kind: u8, body: &[u8]) -> Message {
        let duties = Duties::new(Events::default());
        let duty = duties.parse(kind, body, &schedule()).expect("a duty");
        let slot = u64::from_le_bytes(body[..8].try_into().expect("8 bytes"));
        let reveal = (kind == 1).then(|| self.reveal(0, slot));
        duties.message(&duty, reveal.as_ref(), &NETWORK, &schedule())
    }

    /// The reveal a block at `slot` must carry, from the key's VRF seed.
    pub fn reveal(&self, key: KeyId, slot: u64) -> VrfProof {
        reveal_of(&self.vrf_seeds[usize::from(key)], slot)
    }

    /// The hash of the key's public key, as its tombstone names it: what a `Release` carries.
    pub fn key_hash(&self, key: KeyId) -> [u8; 32] {
        pubkey_hash(&self.trees[usize::from(key)].pubkey())
    }

    /// Spends `n` tokens: `n` distinct attestations (targets 1000 on) begun at new leaves, none finished.
    pub fn spend(&mut self, n: u32) {
        for k in 0..n {
            let reply = self.begin(0, &body(&[0, 1000 + u64::from(k)], k as u8)).expect("begun");
            assert!(matches!(reply, Reply::Begun(_)));
        }
    }

    /// The events that tell a signature's order: commits, what the vault opened, `lean.open`, replies.
    pub fn order(&self) -> Vec<String> {
        self.events
            .list()
            .into_iter()
            .filter(|e| e == "reply" || ["commit", "open ", "lean.open"].iter().any(|p| e.starts_with(p)))
            .collect()
    }
}
