//! licash: ecash with a unilateral exit to Bitcoin.
//!
//! The protocol is specified in the paper (`paper/licash.pdf`). Modules by
//! section: the model's value notes, owner keys and contracts (`note`,
//! `address`, `crypto`, `ec`, `base`); payments and grants
//! (`spend`, `authorization`); recovery and reading Bitcoin (`request`,
//! `chain`, `claim`, `hold`, `recovery`, `disclosure`, `inquiry`, `release`); interoperability
//! (`source`, `route`). The Hub's statement over [`recovery::owed`] is
//! `licash-hp`'s.
//! `codec` holds the canonical bytes of what parties exchange. Value notes
//! (`docs/value-notes.md`) are `value`'s credentials, range, show and balance
//! proofs.

pub mod address;
pub mod amount;
pub mod authorization;
pub mod base;
pub mod chain;
pub mod claim;
mod codec;
pub mod crypto;
pub mod disclosure;
pub mod ec;
pub mod hold;
pub mod inquiry;
pub mod note;
pub mod offer;
pub mod recovery;
pub mod release;
pub mod request;
pub mod route;
pub mod rune;
pub mod source;
pub mod spend;
pub mod value;

pub use amount::Msat;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("invalid point encoding")]
    InvalidPoint,
    #[error("invalid scalar")]
    InvalidScalar,
    #[error("proof does not verify")]
    BadDleq,
    #[error("signature does not verify")]
    BadSignature,
    #[error("{0}")]
    Protocol(String),
}
