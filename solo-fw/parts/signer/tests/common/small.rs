//! A tick and an entropy the test sets, and the admin check, which accepts one authorization it is told.
use super::*;
use std::cell::{Cell, RefCell};

/// The tick: what the test set.
pub struct TickDouble(Rc<Cell<u64>>);

#[derive(Clone, Default)]
pub struct TickHandle(Rc<Cell<u64>>);

impl TickDouble {
    pub fn new(inner: TickHandle) -> Self {
        Self(inner.0)
    }
}

impl TickHandle {
    pub fn set(&self, now_ms: u64) {
        self.0.set(now_ms);
    }
}

impl solo_api::seams::Tick for TickDouble {
    fn now_ms(&self) -> u64 {
        self.0.get()
    }
}

#[derive(Default)]
pub struct EntropyInner {
    fail_next: bool,
    counter: u32,
}

#[derive(Clone, Default)]
pub struct EntropyHandle(Rc<RefCell<EntropyInner>>);

impl EntropyHandle {
    /// The next request for random bytes reports a fault.
    pub fn fail_next(&self) {
        self.0.borrow_mut().fail_next = true;
    }
}

/// 256 fresh bits: the counter, eight times.
pub struct EntropyDouble(EntropyHandle);

impl EntropyDouble {
    pub fn new(inner: EntropyHandle) -> Self {
        Self(inner)
    }
}

impl solo_api::seams::Entropy for EntropyDouble {
    fn random32(&mut self) -> Option<[u8; 32]> {
        let mut inner = self.0.0.borrow_mut();
        if core::mem::take(&mut inner.fail_next) {
            return None;
        }
        inner.counter += 1;
        Some(core::array::from_fn(|i| (inner.counter >> (8 * (i % 4))) as u8))
    }
}

#[derive(Default)]
pub struct AdminInner {
    good: Vec<u8>,
    /// `(admin hash, signed, authorization)` of every check.
    pub calls: Vec<([u8; 32], Vec<u8>, Vec<u8>)>,
}

#[derive(Clone, Default)]
pub struct AdminHandle(Rc<RefCell<AdminInner>>);

impl AdminHandle {
    /// The authorization `verify` accepts; none by default, as the test image's checker does.
    pub fn accept(&self, authorization: &[u8]) {
        self.0.borrow_mut().good = authorization.to_vec();
    }

    /// The authorization `verify` accepts.
    pub fn good(&self) -> Vec<u8> {
        self.0.borrow().good.clone()
    }

    pub fn calls(&self) -> Vec<([u8; 32], Vec<u8>, Vec<u8>)> {
        self.0.borrow().calls.clone()
    }
}

pub struct AdminDouble(AdminHandle);

impl AdminDouble {
    pub fn new(inner: AdminHandle) -> Self {
        Self(inner)
    }
}

impl solo_api::seams::AdminCheck for AdminDouble {
    fn verify(&self, admin_hash: &[u8; 32], signed: &[u8], authorization: &[u8]) -> bool {
        self.0.0.borrow_mut().calls.push((*admin_hash, signed.to_vec(), authorization.to_vec()));
        authorization == self.0.0.borrow().good
    }
}
