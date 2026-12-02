//! The DNS servers Linux lists in `resolv.conf` files, for
//! [`PhysicalNetwork::dns_servers`](crate::PhysicalNetwork::dns_servers).

// Windows lists its servers by adapter, and macOS takes only how a server is
// written. The rest is built there for its tests.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::net::IpAddr;

use crate::network::Zoned;
use crate::{Error, Result};

/// The most of one file that is read.
const MOST: u64 = 1 << 20;

/// The servers listed in the files at `paths`, with the number of the
/// interface each is on as `index` gives it for an interface's name. A file
/// that is not there lists none; one that cannot be read is an error, never
/// "none".
pub(crate) fn servers(paths: &[&str], index: &dyn Fn(&str) -> Option<u32>) -> Result<Vec<Zoned>> {
    let mut servers = Vec::new();
    for path in paths {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(Error::Failed(format!("{path}: {error}"))),
        };
        let mut text = Vec::new();
        let read = file.take(MOST + 1).read_to_end(&mut text);
        read.map_err(|error| Error::Failed(format!("{path}: {error}")))?;
        let whole = text.len() as u64 <= MOST;
        let found = listed(&String::from_utf8_lossy(&text), index).filter(|_| whole);
        let unclear = || Error::Failed(format!("{path}: not understood"));
        servers.extend(found.ok_or_else(unclear)?);
    }
    Ok(servers)
}

/// The servers in the text of one file: the first word after each
/// `nameserver`. `None` when one cannot be read, such as in an older
/// spelling that the system's resolver takes: the rest would not be all of
/// them.
fn listed(text: &str, index: &dyn Fn(&str) -> Option<u32>) -> Option<Vec<Zoned>> {
    let mut servers = Vec::new();
    for line in text.lines() {
        let mut words = line.split_ascii_whitespace();
        if words.next() == Some("nameserver") {
            servers.push(server(words.next()?, index)?);
        }
    }
    Some(servers)
}

/// One server as it is written, its IPv6 zone, a name or a number, as a
/// number, or 0 when there is none or it names no interface.
pub(crate) fn server(text: &str, index: &dyn Fn(&str) -> Option<u32>) -> Option<Zoned> {
    let mut parts = text.splitn(2, '%');
    let addr = parts.next()?.parse::<IpAddr>().ok()?;
    let zone = parts
        .next()
        .and_then(|z| z.parse().ok().or_else(|| index(z)));
    Some((addr, zone.unwrap_or(0)))
}

#[cfg(test)]
#[path = "resolv_conf_tests.rs"]
mod tests;
