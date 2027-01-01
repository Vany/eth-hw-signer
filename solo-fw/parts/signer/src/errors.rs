//! What a commit error becomes on the wire.
use solo_api::{seams::{BoardState, CommitError}, Refusal};

/// `Value` is an admin act's refusal, elsewhere a failed commit.
pub fn of(error: CommitError, admin: bool) -> Refusal {
    match error {
        CommitError::State(BoardState::AwaitProvisioning) => Refusal::NotProvisioned,
        CommitError::State(_) => Refusal::BoardFrozen,
        CommitError::CounterWorn => Refusal::CounterWorn,
        CommitError::RetryLater => Refusal::Busy,
        CommitError::Flash => Refusal::CommitFailed,
        CommitError::Value => if admin { Refusal::ActRefused } else { Refusal::CommitFailed },
    }
}
