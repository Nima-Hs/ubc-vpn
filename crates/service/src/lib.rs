//! The service's logic, as a library. The binary is a thin wrapper round
//! [`Service::start`], and the tests drive the same code through the platform
//! fake.
//!
//! One file per job: `args` (the command line), `policy` (the policy file),
//! `owner` (the state file), `logs` (the log), `hub` (who is connected and
//! what they are told), `queue` (what waits to be written to one of them),
//! `server` (the channel), `diagnostics` (what the service says about
//! itself), `session` (the connection state machine), `connect`, `verify`
//! and `teardown` (its three steps), and `update` (a change of routes while
//! connected).

use std::sync::{Mutex, MutexGuard, PoisonError};

pub mod args;
mod connect;
mod diagnostics;
mod full;
mod hub;
pub mod install;
mod logs;
mod owner;
pub mod policy;
mod queue;
mod server;
mod session;
mod teardown;
mod update;
mod verify;
mod words;

pub use full::MODE_CHANGED;
pub use logs::{CAPACITY as LOG_CAPACITY, LINGER, Logs, NOT_LOGGED, REQUEST_LINES};
pub use server::{
    MAX_CONNECTIONS, MAX_PER_STRANGER, MAX_STRANGERS, Service, Timeouts, clean_up, may_clean_up,
};
pub use session::{ABANDONED, NO_NETWORKS_FOR_SPLIT};
pub use update::ROUTES_CHANGED;
pub use verify::{CATCH_ALL_UNCONFIRMED, DNS_UNCONFIRMED};

/// Locks a mutex, carrying on after another thread panicked while holding it.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
