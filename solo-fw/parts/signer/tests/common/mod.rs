//! The doubles for the tests. All of them append to one shared event list, so that order can be asserted.
//!
//! Every test binary compiles this module and uses a part of it.
#![allow(dead_code)]
mod duties;
mod lean;
mod rig;
mod small;
mod store;
mod vault;

pub use duties::*;
pub use lean::*;
pub use rig::*;
pub use small::*;
pub use store::*;
pub use vault::*;

use solo_signer::Platform;
use std::cell::RefCell;
use std::rc::Rc;

/// One shared event list: `commit n`, `open Seed`, `open Prf`, `lean.open e`, `reply`, ...
#[derive(Clone, Default)]
pub struct Events(pub Rc<RefCell<Vec<String>>>);

impl Events {
    pub fn log(&self, event: impl Into<String>) {
        self.0.borrow_mut().push(event.into());
    }

    pub fn list(&self) -> Vec<String> {
        self.0.borrow().clone()
    }

    pub fn clear(&self) {
        self.0.borrow_mut().clear();
    }

    /// How often an event that starts with `prefix` was logged.
    pub fn count(&self, prefix: &str) -> usize {
        self.0.borrow().iter().filter(|e| e.starts_with(prefix)).count()
    }
}

/// The platform of the doubles.
pub struct TestPlatform;

impl Platform for TestPlatform {
    type Store = Store;
    type Lean = Lean;
    type Duties = Duties;
    type Vault = Vault;
    type Admin = AdminDouble;
    type Tick = TickDouble;
    type Entropy = EntropyDouble;
}
