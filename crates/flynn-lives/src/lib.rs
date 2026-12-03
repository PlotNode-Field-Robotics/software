//! FLYNN LIVES (D-049, D-051, D-052): the nightly watchdogs.
//!
//! - [`ledger`], [`seal`]: every DUMONT `ci-ok` verdict and every signed FLYNN
//!   card, sealed into an append-only hash chain.
//! - [`history`], [`allowlist`]: the nightly walk over `main` that flags any
//!   commit that did not arrive through a SAILER merge with a sealed verdict
//!   (and a valid card when protected paths changed).
//! - [`activity`]: what the walk cannot see (W-2): force-pushes and pushes
//!   that main no longer shows, pushes to the ledger, and attested builds
//!   of commits main never accepted.
//! - [`settings`]: the nightly audit of GitHub's live settings against a
//!   FLYNN-signed baseline.
//!
//! All logic is here and is tested on recorded, synthetic API responses; the
//! workflow (`.github/workflows/flynn-lives.yml`) only runs the commands.

pub mod activity;
pub mod allowlist;
pub mod api;
pub mod history;
pub mod ledger;
pub mod seal;
pub mod settings;
pub mod trust;
