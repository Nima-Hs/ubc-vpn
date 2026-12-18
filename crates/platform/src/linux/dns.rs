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

use super::dns_block::Block;
use super::netlink::{self, Link};
use crate::{Dns, DnsBlock, Error, PhysicalNetwork, Result, SplitDns, Verified};

/// How the name of every tunnel device of the product's starts.
pub(super) const TUN_PREFIX: &str = "ubcvpn";

/// What the kernel makes a tunnel device as.
const TUN: &str = "tun";

/// The most announced domains that are claimed.
const MOST_CLAIMED: usize = 64;

/// Split DNS in resolved, on links whose names start with `prefix`, and full
/// mode's DNS block. Tests give their own devices' prefix, so they never
/// touch the product's.
///
/// The service uses this type itself, with nothing between, so the shared
/// checks are of what it runs.
pub(super) struct LinuxDns {
    prefix: &'static str,
    /// Goes with this value, as with the process.
    block: Block,
}

impl LinuxDns {
    pub(super) const fn new(prefix: &'static str) -> Self {
        Self::with(prefix, Block::new(resolved::user))
    }

    /// With a block of the caller's.
    pub(super) const fn with(prefix: &'static str, block: Block) -> Self {
        Self { prefix, block }
    }

    /// The block itself. For tests.
    #[cfg(test)]
    pub(super) const fn block(&self) -> &Block {
        &self.block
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

impl LinuxDns {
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

impl LinuxDns {
    /// Claims, beside the catch-all, the domains every other link announced
    /// but another software tunnel: what resolved would send to that link
    /// before `~.`. Not only the link the gateway is reached by, which need
    /// not be the one that announced them, as when the gateway is reached by
    /// a second network card or a virtual one. Another VPN keeps its names:
    /// the block lets them through to it. `_physical`, the network the
    /// gateway is reached by, is not read: its domains are among them (#488).
    pub(super) fn claim(&self, _physical: &PhysicalNetwork) -> Result<()> {
        let (link, state) = self.target()?;
        if !state.takes_all() {
            return Err(Error::NotFound);
        }
        let links = netlink::links().map_err(|error| Error::Failed(error.to_string()))?;
        let announcing: Vec<u32> = links
            .iter()
            .filter(|l| !l.name.starts_with(self.prefix) && !l.software_tunnel())
            .map(|l| l.index)
            .collect();
        let names = state.names();
        let mut claimed: Vec<String> = resolved::every_domain()?
            .into_iter()
            .filter(|(index, name)| announcing.contains(index) && resolved::is_claimable(name))
            .map(|(_, name)| name)
            .filter(|name| !names.contains(name))
            .collect();
        claimed.sort_unstable();
        claimed.dedup();
        claimed.truncate(MOST_CLAIMED);
        resolved::claim(link.index, &names, &claimed)
    }

    /// Whether any link of ours holds a claim, as resolved says now. It holds
    /// none once the tunnel is gone, or where resolved does not run.
    fn is_claimed(&self) -> Result<bool> {
        if self.ours()?.is_empty() || !resolved::running()? {
            return Ok(false);
        }
        Ok(self.states()?.iter().any(|(_, state)| state.has_claim()))
    }
}

/// `resolvers` as a link's DNS servers are compared: in any order.
fn as_servers(resolvers: &[Ipv4Addr]) -> Vec<IpAddr> {
    let mut servers: Vec<IpAddr> = resolvers.iter().copied().map(IpAddr::V4).collect();
    servers.sort_unstable();
    servers.dedup();
    servers
}

/// Refuses the catch-all beside somebody else's, from whether anything else
/// takes every name (`taken`): resolved would ask both, so every name would
/// also leave by the other. Where resolved could not say, it is refused too.
///
/// # Errors
///
/// [`Error::AlreadyExists`] when something else takes every name, and the
/// error `taken` holds when resolved could not say.
fn alone(taken: Result<bool>) -> Result<()> {
    // Security rule: never beside another catch-all, and never on a guess.
    match taken? {
        false => Ok(()),
        true => Err(Error::AlreadyExists),
    }
}

/// Whether the catch-all for `resolvers` is in effect, from what resolved
/// said: whether it is `usable`, what it holds for each link of ours
/// (`states`), and whether anything else takes every name (`taken`).
///
/// Security rule: what resolved could not say makes the answer `Unknown`,
/// never `Yes`.
fn catch_all_verdict(
    usable: Result<bool>,
    states: Result<Vec<resolved::LinkState>>,
    taken: Result<bool>,
    resolvers: &[Ipv4Addr],
) -> Verified {
    match usable {
        Ok(true) => {}
        Ok(false) => return Verified::No,
        Err(_) => return Verified::Unknown,
    }
    let Ok(mut set) = states else {
        return Verified::Unknown;
    };
    set.retain(resolved::LinkState::has_dns);
    match set.as_slice() {
        [only] if only.takes_all() && only.asks_exactly(resolvers) => {}
        _ => return Verified::No,
    }
    match taken {
        Ok(false) => Verified::Yes,
        Ok(true) => Verified::No,
        Err(_) => Verified::Unknown,
    }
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

impl Dns for LinuxDns {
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
        alone(self.taken_by_others())?;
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
        let states = self
            .states()
            .map(|all| all.into_iter().map(|(_, state)| state).collect());
        catch_all_verdict(
            resolved::usable(),
            states,
            self.taken_by_others(),
            resolvers,
        )
    }

    fn foreign_catch_all(&self) -> Result<bool> {
        if !resolved::usable()? {
            return Err(Error::Unsupported);
        }
        self.taken_by_others()
    }

    fn dns_block_possible(&self) -> Result<DnsBlock> {
        self.block.possible()
    }

    fn block_dns(&self, tunnel: &str) -> Result<()> {
        self.block.install(tunnel)
    }

    fn refresh_dns_block(&self, tunnel: &str) -> Result<()> {
        self.block.refresh(tunnel)
    }

    fn unblock_dns(&self) -> Result<()> {
        if self.is_claimed()? {
            return Err(Error::InvalidInput);
        }
        self.block.remove()
    }

    fn dns_block_matches(&self, tunnel: &str) -> Verified {
        self.block.matches(tunnel)
    }

    fn claim_announced(&self, physical: &PhysicalNetwork) -> Result<()> {
        if !self.block.is_there()? {
            return Err(Error::NotFound);
        }
        self.claim(physical)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn failed() -> Error {
        Error::Failed("resolved did not answer".to_string())
    }

    // Security rule: the catch-all is never set beside another, nor where
    // resolved could not say whether there is one.
    #[test]
    fn the_catch_all_goes_only_where_nothing_else_takes_every_name() {
        assert_eq!(alone(Ok(false)), Ok(()));
        assert_eq!(alone(Ok(true)), Err(Error::AlreadyExists));
        assert_eq!(alone(Err(failed())), Err(failed()));
    }

    // Security rule: whatever resolved could not say makes the catch-all's
    // check `Unknown`, never `Yes`.
    #[test]
    fn the_catch_all_is_in_effect_only_as_far_as_resolved_says() {
        let resolver = [Ipv4Addr::new(192, 0, 2, 53)];
        let set = resolved::LinkState {
            dns_scope: true,
            servers: vec![IpAddr::V4(resolver[0])],
            domains: vec![(".".to_string(), true)],
            default_route: true,
            llmnr: "no".to_string(),
            multicast_dns: "no".to_string(),
        };
        let verdict = |usable, states, taken| catch_all_verdict(usable, states, taken, &resolver);
        let ok = || Ok(vec![set.clone()]);
        assert_eq!(verdict(Ok(true), ok(), Ok(false)), Verified::Yes);
        assert_eq!(verdict(Ok(true), ok(), Ok(true)), Verified::No, "another");
        assert_eq!(verdict(Ok(false), ok(), Ok(false)), Verified::No);
        let unknown = [
            verdict(Err(failed()), ok(), Ok(false)),
            verdict(Ok(true), Err(failed()), Ok(false)),
            verdict(Ok(true), ok(), Err(failed())),
        ];
        assert_eq!(unknown, [Verified::Unknown; 3]);
        let without = resolved::LinkState {
            domains: Vec::new(),
            ..set.clone()
        };
        let other = Ok(vec![without]);
        assert_eq!(verdict(Ok(true), other, Ok(false)), Verified::No);
    }
}
