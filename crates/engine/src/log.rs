//! Where an engine's log lines go, with redaction built in.
//!
//! [`LogSink`] lives in a file of its own so that its fields are private to
//! this file. Rust privacy is per module: code anywhere else in the crate,
//! the `libopenconnect` binding included, can reach the caller's log
//! callback only through [`LogSink::log`].
//!
//! **Never put an engine, the binding or any other code in this file, and
//! never widen a field's visibility.** A test fails if a field becomes
//! reachable.

use std::sync::{Arc, Mutex, PoisonError};

use ubc_vpn_core::redact::{REDACTED, Secret, gateway_said, redact_line};

/// Whether debug-level lines can be delivered at all in this build.
///
/// True only when the `debug-logs` Cargo feature is on **and** the build has
/// debug assertions (or it is this crate's own test build). Shipped binaries
/// are release builds and must not enable the feature, so either mistake
/// alone still leaves debug output off. It is off because the library's debug
/// output holds the session cookie.
///
/// Without the feature it is false whatever the build profile:
///
/// ```
/// assert!(cfg!(feature = "debug-logs") || !ubc_vpn_engine::DEBUG_LINES);
/// ```
pub const DEBUG_LINES: bool = cfg!(all(any(test, feature = "debug-logs"), debug_assertions));

/// How serious a log line is. Ordered from least to most detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    /// Something failed.
    Error,
    /// Normal progress.
    Info,
    /// Protocol detail. Delivered only where [`DEBUG_LINES`] is true.
    Debug,
}

/// The shortest value, in bytes, that [`LogSink::hide`] will register.
pub const MIN_HIDDEN_LEN: usize = 4;

type LogFn = dyn Fn(LogLevel, &str) + Send + Sync;

/// Where an engine's log lines go. Clones share one destination.
///
/// The caller may rely on every line it receives: being no more detailed than
/// the level it asked for; having had every value registered with
/// [`LogSink::hide`] removed; and having been through [`redact_line`], or,
/// for the gateway's own words from [`LogSink::gateway_said`], through
/// [`gateway_said`], which keeps them but masks Duo passcodes.
///
/// The callback cannot be reached except through [`LogSink::log`]:
///
/// ```compile_fail
/// fn callback(s: ubc_vpn_engine::LogSink) { let _ = &s.write; }
/// ```
///
/// ```compile_fail
/// fn level(mut s: ubc_vpn_engine::LogSink) { s.max = ubc_vpn_engine::LogLevel::Debug; }
/// ```
#[derive(Clone)]
pub struct LogSink {
    max: LogLevel,
    write: Arc<LogFn>,
    hidden: Arc<Mutex<Vec<Secret>>>,
}

impl LogSink {
    /// Delivers lines up to and including `max` to `write`, one line per call.
    /// `write` must not call back into this sink.
    pub fn new(max: LogLevel, write: impl Fn(LogLevel, &str) + Send + Sync + 'static) -> Self {
        let max = if DEBUG_LINES {
            max
        } else {
            max.min(LogLevel::Info)
        };
        Self {
            max,
            write: Arc::new(write),
            hidden: Arc::default(),
        }
    }

    /// A sink that throws everything away.
    pub fn none() -> Self {
        Self::new(LogLevel::Error, |_, _| {})
    }

    /// For engines: registers a value that must never appear in a line, from
    /// now on and in every clone. Engines register the cookie and each answer
    /// as soon as they hold it. This catches a secret on a line that carries
    /// no marker [`redact_line`] knows.
    ///
    /// What it covers is narrow: the exact text of the value, found whole
    /// inside the text of one [`LogSink::log`] call, line breaks included. It
    /// does not catch a value split across two calls, or an encoded form of
    /// it such as base64 or URL escaping. A value shorter than
    /// [`MIN_HIDDEN_LEN`] bytes is not registered, because removing every
    /// occurrence of, say, `1` would shred ordinary lines; marker redaction
    /// still applies to it.
    pub fn hide(&self, secret: &Secret) {
        if secret.expose().len() >= MIN_HIDDEN_LEN {
            self.hidden().push(secret.clone());
        }
    }

    /// For engines: reports raw output. It is filtered by level and scrubbed
    /// of hidden values as a whole, then split into lines and redacted before
    /// the caller sees it.
    pub fn log(&self, level: LogLevel, text: &str) {
        if level > self.max {
            return;
        }
        for line in self.scrubbed(text).lines() {
            (self.write)(level, &redact_line(line));
        }
    }

    /// For engines: reports, as one error line, the words a gateway showed
    /// on its login form: its error, or its message. Only text from the
    /// form itself may come here, never a line of the library's.
    ///
    /// Every hidden value is removed, as in [`LogSink::log`], but the rest
    /// of the gateway's words are kept: see [`gateway_said`].
    pub fn gateway_said(&self, words: &str) {
        (self.write)(LogLevel::Error, &gateway_said(&self.scrubbed(words)));
    }

    /// `text` with every hidden value replaced by the marker.
    fn scrubbed(&self, text: &str) -> String {
        let mut text = text.to_string();
        for secret in self.hidden().iter() {
            text = text.replace(secret.expose(), REDACTED);
        }
        text
    }

    fn hidden(&self) -> std::sync::MutexGuard<'_, Vec<Secret>> {
        self.hidden.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
