//! DISC, the kernel's append-only, hash-chained ledger (K0).
//!
//! This is stage 3 slice S1. The record format is the ledger envelope: a
//! 105-byte header (137 with a basis) followed by the payload. Integers are
//! big-endian and fixed width. The chain hash covers the canonical header
//! bytes, never the stored bytes.
//!
//! Kernel rules: zero dependencies, no build script, no unsafe code, the clock
//! and the hash function are injected (time arrives in `Ctx`, the hash through
//! the `Digest` trait). The shipped SHA-256 lives in a separate crate (S2).
//! DISC never reads payloads, except for the seal it writes itself.
//!
//! `append` clones the `State` (O(n) per call). That is fine for the proof
//! pilot and keeps `append` a pure function; the `Store` design replaces the
//! in-memory state with a head plus indexes later.
//!
//! TODO(stand-in, see plan Store::blob): label `joshua` needs a basis that is
//! the digest of the signed approval envelope (ledger-envelope.md section 3,
//! approval-envelope.md). DISC cannot see envelopes yet, so for now a basis
//! is accepted only if it equals the `phash` of a non-seal record in an
//! earlier sealed batch. Open question for the Store design: is an envelope a
//! ledger record (then `phash` is right) or a blob held by the store beside
//! the ledger (then DISC needs a blob lookup and the envelope verifier of
//! ledger-envelope.md section 9)?
//!
//! TODO(Q1, owner question pending): the seal payload will gain an `ext`
//! bitmask for the idempotency key and the saga step label. Not built yet; the
//! seal payload below is exactly the 45 bytes of the envelope.
//! TODO(Q8, owner question pending): header flag b3, "holds private details
//! about other people". Until it is decided, flags b3..b7 are reserved and a
//! header that sets them is refused.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod append;
mod digest;
mod header;
mod seal;
mod state;
mod store;
#[cfg(test)]
mod testutil;

pub use append::{append, Ctx, Draft, Refusal};
pub use digest::{chain_hash, payload_hash, Digest, TAG_CHAIN, TAG_PAYLOAD};
pub use header::{
    FormatError, Header, Record, BASE_LEN, BASIS_LEN, FLAG_BASIS, FLAG_CLAMPED, FLAG_CREDENTIAL,
    LABEL_AI_GUESS, LABEL_DOCUMENT, LABEL_JOSHUA, LABEL_OUTSIDE, LABEL_RESEARCH, VERSION,
};
pub use seal::{Seal, SEAL_KIND, SEAL_LEN, SEAL_SV};
pub use state::{
    decode_all, encode_all, replay, verify_chain, Head, State, VerifyError, VerifyKind,
};
pub use store::{load, persist, Store, StoreFault};
