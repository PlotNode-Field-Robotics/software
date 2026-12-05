//! LORA v0: nothing the owner said is lost (D-014, build-gate-tower §5.8).
//!
//! The library is pure std, deterministic and free of network and clock.
//! The only host-specific part is the key store, which sits behind the one
//! [`keys::KeyStore`] interface (D-164: LORA moves from the Mac to the
//! aarch64-linux home box in stage 5).
//!
//! Flow: [`segment`] splits source markdown into utterances with keyed ids;
//! [`state`] refuses edits to already-recorded source files; [`ideas`]
//! checks that every IDEA quotes exact words; [`coverage`] reports every
//! utterance that is neither covered nor disposed; [`merkle`] roots the ids;
//! [`cert`] builds the text-free certificate and signs it through
//! [`cert::Signer`] (the real one is [`ssh::SshKeygenSigner`]). [`pipeline`] ties the steps together.

pub mod cert;
pub mod cli;
pub mod coverage;
pub mod error;
pub mod ideas;
pub mod keys;
pub mod merkle;
pub mod pipeline;
pub mod segment;
pub mod sha256;
pub mod ssh;
pub mod state;

pub use error::Error;
pub use sha256::Id;
