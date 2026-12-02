//! The DNS servers macOS and Linux list in `resolv.conf` files, for
//! [`PhysicalNetwork::dns_servers`](crate::PhysicalNetwork::dns_servers).

// Windows lists its servers by adapter. This is built there for its tests.
#![cfg_attr(windows, allow(dead_code))]

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::net::IpAddr;

use crate::{Error, Result};

/// The most of one file that is read.
const MOST: u64 = 1 << 20;

/// The servers listed in the files at `paths`. A file that is not there
/// lists none; one that cannot be read is an error, never "none".
pub(crate) fn servers(paths: &[&str]) -> Result<Vec<IpAddr>> {
    let mut servers = Vec::new();
    for path in paths {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(Error::Failed(format!("{path}: {error}"))),
        };
        let mut text = Vec::new();
        let read = file.take(MOST).read_to_end(&mut text);
        read.map_err(|error| Error::Failed(format!("{path}: {error}")))?;
        servers.extend(listed(&String::from_utf8_lossy(&text)));
    }
    Ok(servers)
}

/// The servers in the text of one file: the first word after each
/// `nameserver`, with any IPv6 zone left off. Anything else is passed over.
fn listed(text: &str) -> impl Iterator<Item = IpAddr> {
    text.lines().filter_map(|line| {
        let mut words = line.split_ascii_whitespace();
        match words.next()? {
            "nameserver" => words.next()?.split('%').next()?.parse().ok(),
            _ => None,
        }
    })
}

#[cfg(test)]
#[path = "resolv_conf_tests.rs"]
mod tests;
