//! Split DNS on Linux, in systemd-resolved, on the tunnel's link: its DNS
//! servers, the domains for routing only (`~domain`), and its default route,
//! LLMNR and multicast DNS off. Full mode's catch-all is the root domain
//! (`~.`) beside them, with the link's default route on. resolved is asked
//! through busctl (see [`resolved`]).
//!
//! resolved sends a name to every link whose domains match it best, and to
//! default-route links only when no domain does. So `~.` takes every name
//! from the physical network's link, which has the default route, except
//! those under a domain that link has of its own: a name under a domain the
//! local network announced, and a name of one label when it announced any.
//! resolved has no setting that would put `~.` before those, and changing
//! another link's settings would be changing what is not ours.
//!
//! What is the product's is told by the link's name: the tunnel device's
//! name starts with [`TUN_PREFIX`], and only such links are ever changed.
//! Their settings in resolved go with the link, so a crash leaves nothing
//! once the device has gone, and start-up takes back anything still there.

#[path = "resolved.rs"]
pub(super) mod resolved;

use std::net::{IpAddr, Ipv4Addr};

use super::netlink::{self, Link};
use crate::unsupported::Native;
use crate::{Dns, Error, PhysicalNetwork, Result, SplitDns, Verified};

/// How the name of every tunnel device of the product's starts.
pub(super) const TUN_PREFIX: &str = "ubcvpn";

/// What the kernel makes a tunnel device as.
const TUN: &str = "tun";

/// Linux DNS: [`Resolved`] for the product's tunnel devices.
pub(super) struct LinuxDns;

const PRODUCT: Resolved = Resolved::new(TUN_PREFIX);

/// Split DNS in resolved, on links whose names start with `prefix`. Tests
/// give their own devices' prefix, so they never touch the product's.
pub(super) struct Resolved {
    prefix: &'static str,
}

impl Resolved {
    pub(super) const fn new(prefix: &'static str) -> Self {
        Self { prefix }
    }

    /// The links whose names mark them as ours.
    fn ours(&self) -> Result<Vec<Link>> {
        let links = netlink::links().map_err(|error| Error::Failed(error.to_string()))?;
        let ours = links
            .into_iter()
            .filter(|link| link.name.starts_with(self.prefix));
        Ok(ours.collect())
    }
}

/// The link the one tunnel's DNS is on, and what it holds.
type Target = (Link, resolved::LinkState);

impl Resolved {
    /// Every link of ours, and what resolved holds for it.
    fn states(&self) -> Result<Vec<Target>> {
        let state = |link: Link| Ok((resolved::link_state(link.index)?, link));
        let states = self.ours()?.into_iter().map(state);
        states
            .map(|one| one.map(|(state, link)| (link, state)))
            .collect()
    }

    /// The tunnel: the one link of ours with DNS set, or, when none has any
    /// yet, the one tunnel device there is.
    fn target(&self) -> Result<Target> {
        let states = self.states()?.into_iter();
        let (set, unset): (Vec<Target>, Vec<Target>) = states
            .filter(|(link, _)| link.kind.as_deref() == Some(TUN))
            .partition(|(_, state)| state.has_dns());
        let mut candidates = if set.is_empty() { unset } else { set };
        match (candidates.pop(), candidates.pop()) {
            (Some(only), None) => Ok(only),
            (None, _) => Err(Error::NotFound),
            _ => Err(Error::Failed("there is more than one tunnel".to_string())),
        }
    }

    /// Whether anything but our own links takes every name.
    fn taken_by_others(&self) -> Result<bool> {
        let ours: Vec<u32> = self.ours()?.iter().map(|link| link.index).collect();
        resolved::taken_by_others(&ours)
    }
}

/// `resolvers` as a link's DNS servers are compared: in any order.
fn as_servers(resolvers: &[Ipv4Addr]) -> Vec<IpAddr> {
    let mut servers: Vec<IpAddr> = resolvers.iter().copied().map(IpAddr::V4).collect();
    servers.sort_unstable();
    servers.dedup();
    servers
}

/// The setting checked before anything is asked: resolvers and domains
/// there are, not too many, and each one valid.
fn check(dns: &SplitDns) -> Result<()> {
    let domains_ok = !dns.domains.is_empty()
        && dns.domains.len() <= resolved::MOST_DOMAINS
        && dns
            .domains
            .iter()
            .all(|name| resolved::is_valid_domain(name));
    let resolvers_ok = !dns.resolvers.is_empty()
        && dns
            .resolvers
            .iter()
            .all(|r| resolved::is_valid_resolver(*r));
    match domains_ok && resolvers_ok {
        true => Ok(()),
        false => Err(Error::InvalidInput),
    }
}

impl Dns for Resolved {
    fn set_split_dns(&self, tunnel: &str, dns: &SplitDns) -> Result<()> {
        check(dns)?;
        // Security rule: a link not named as ours is never changed, so that
        // clearing, which goes by the name, always finds what was set.
        if !tunnel.starts_with(self.prefix) {
            return Err(Error::InvalidInput);
        }
        let ours = self.ours()?;
        let device = ours
            .iter()
            .find(|link| link.name == tunnel)
            .ok_or(Error::NotFound)?;
        if device.kind.as_deref() != Some(TUN) {
            let kind = device.kind.as_deref().unwrap_or("none given");
            let message = format!("{tunnel} is not a tunnel device (kind {kind})");
            return Err(Error::Failed(message));
        }
        if !resolved::usable()? {
            return Err(Error::Unsupported);
        }
        // There is one tunnel: what an earlier one was given goes.
        for other in ours.iter().filter(|link| link.index != device.index) {
            revert(other)?;
        }
        // Full mode's catch-all stays while its split domains change.
        let all = resolved::link_state(device.index)?.takes_all();
        resolved::set_link(device.index, &dns.resolvers, &dns.domains, all).inspect_err(|_| {
            // Never left half set. With the catch-all the caller's teardown
            // does that: reverting here would let every name go elsewhere.
            if !all {
                let _ = resolved::revert_link(device.index);
            }
        })
    }

    fn clear_split_dns(&self) -> Result<()> {
        let ours = self.ours()?;
        // Nothing of ours can be in effect where resolved is not running.
        if ours.is_empty() || !resolved::running()? {
            return Ok(());
        }
        let mut failed = None;
        for link in &ours {
            if let Err(error) = revert(link) {
                failed = Some(error);
            }
        }
        failed.map_or(Ok(()), Err)
    }

    fn split_dns_matches(&self, dns: &SplitDns) -> Verified {
        let Ok(ours) = self.ours() else {
            return Verified::Unknown;
        };
        if ours.is_empty() {
            return Verified::No;
        }
        match resolved::usable() {
            Ok(true) => {}
            Ok(false) => return Verified::No,
            Err(_) => return Verified::Unknown,
        }
        let mut set = Vec::new();
        for link in &ours {
            match resolved::link_state(link.index) {
                Ok(state) if state.has_dns() => set.push(state),
                Ok(_) => {}
                Err(_) => return Verified::Unknown,
            }
        }
        match set.as_slice() {
            [only] if only.is_exactly(&dns.resolvers, &dns.domains) => Verified::Yes,
            _ => Verified::No,
        }
    }

    fn set_catch_all_dns(&self, resolvers: &[Ipv4Addr]) -> Result<()> {
        let valid = resolvers.iter().all(|r| resolved::is_valid_resolver(*r));
        if resolvers.is_empty() || !valid {
            return Err(Error::InvalidInput);
        }
        if !resolved::usable()? {
            return Err(Error::Unsupported);
        }
        let (link, state) = self.target()?;
        // A link has one list of servers, which the split DNS uses too.
        let mut servers = state.servers.clone();
        servers.sort_unstable();
        servers.dedup();
        if state.has_dns() && servers != as_servers(resolvers) {
            return Err(Error::InvalidInput);
        }
        // Security rule: never beside another catch-all. resolved would ask
        // both, so every name would also leave by the other.
        if self.taken_by_others()? {
            return Err(Error::AlreadyExists);
        }
        resolved::set_link(link.index, resolvers, &state.names(), true)
    }

    fn clear_catch_all_dns(&self) -> Result<()> {
        if self.ours()?.is_empty() || !resolved::running()? {
            return Ok(());
        }
        for (link, state) in self.states()? {
            if !state.takes_all() {
                continue;
            }
            let names = state.names();
            if names.is_empty() {
                revert(&link)?;
                continue;
            }
            let v4 = |server: &IpAddr| match server {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            };
            let resolvers: Vec<Ipv4Addr> = state.servers.iter().filter_map(v4).collect();
            resolved::set_link(link.index, &resolvers, &names, false)?;
        }
        Ok(())
    }

    fn catch_all_dns_matches(&self, resolvers: &[Ipv4Addr]) -> Verified {
        let Ok(ours) = self.ours() else {
            return Verified::Unknown;
        };
        if ours.is_empty() {
            return Verified::No;
        }
        match resolved::usable() {
            Ok(true) => {}
            Ok(false) => return Verified::No,
            Err(_) => return Verified::Unknown,
        }
        let Ok(mut set) = self.states() else {
            return Verified::Unknown;
        };
        set.retain(|(_, state)| state.has_dns());
        match set.as_slice() {
            [(_, only)] if only.takes_all() && only.asks_exactly(resolvers) => {}
            _ => return Verified::No,
        }
        match self.taken_by_others() {
            Ok(false) => Verified::Yes,
            Ok(true) => Verified::No,
            Err(_) => Verified::Unknown,
        }
    }

    fn foreign_catch_all(&self) -> Result<bool> {
        if !resolved::usable()? {
            return Err(Error::Unsupported);
        }
        self.taken_by_others()
    }

    fn block_dns(&self, tunnel: &str) -> Result<()> {
        Native.block_dns(tunnel)
    }

    fn refresh_dns_block(&self, tunnel: &str) -> Result<()> {
        Native.refresh_dns_block(tunnel)
    }

    fn unblock_dns(&self) -> Result<()> {
        Native.unblock_dns()
    }

    fn dns_block_matches(&self, tunnel: &str) -> Verified {
        Native.dns_block_matches(tunnel)
    }

    fn claim_announced(&self, physical: &PhysicalNetwork) -> Result<()> {
        Native.claim_announced(physical)
    }
}

/// Takes back what resolved holds for `link`. A link that went in the
/// meantime has nothing left to take back.
fn revert(link: &Link) -> Result<()> {
    match resolved::revert_link(link.index) {
        Ok(()) => Ok(()),
        Err(error) => {
            let still_there = netlink::links()
                .map(|links| links.iter().any(|l| l.index == link.index))
                .unwrap_or(true);
            match still_there {
                true => Err(error),
                false => Ok(()),
            }
        }
    }
}

impl Dns for LinuxDns {
    fn set_split_dns(&self, tunnel: &str, dns: &SplitDns) -> Result<()> {
        PRODUCT.set_split_dns(tunnel, dns)
    }

    fn clear_split_dns(&self) -> Result<()> {
        PRODUCT.clear_split_dns()
    }

    fn split_dns_matches(&self, dns: &SplitDns) -> Verified {
        PRODUCT.split_dns_matches(dns)
    }

    fn set_catch_all_dns(&self, resolvers: &[Ipv4Addr]) -> Result<()> {
        PRODUCT.set_catch_all_dns(resolvers)
    }

    fn clear_catch_all_dns(&self) -> Result<()> {
        PRODUCT.clear_catch_all_dns()
    }

    fn catch_all_dns_matches(&self, resolvers: &[Ipv4Addr]) -> Verified {
        PRODUCT.catch_all_dns_matches(resolvers)
    }

    fn foreign_catch_all(&self) -> Result<bool> {
        PRODUCT.foreign_catch_all()
    }

    fn block_dns(&self, tunnel: &str) -> Result<()> {
        PRODUCT.block_dns(tunnel)
    }

    fn refresh_dns_block(&self, tunnel: &str) -> Result<()> {
        PRODUCT.refresh_dns_block(tunnel)
    }

    fn unblock_dns(&self) -> Result<()> {
        PRODUCT.unblock_dns()
    }

    fn dns_block_matches(&self, tunnel: &str) -> Verified {
        PRODUCT.dns_block_matches(tunnel)
    }

    fn claim_announced(&self, physical: &PhysicalNetwork) -> Result<()> {
        PRODUCT.claim_announced(physical)
    }
}
