//! Tests that pin down mutants the original unit tests left alive. Each file
//! targets the missed mutants of one module (see `locks/mutants-missed.lock`).

mod evidence;
mod github;
mod gitscan;
mod guard;
mod lint;
mod main_fns;
mod mutants;
mod mutcover;
mod util;
