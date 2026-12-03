//! Full mode's routes on Linux: the halves on the tunnel, and what makes
//! the IPv6 ones a block.
//!
//! The kernel sends an IPv6 packet from any address the machine has, not
//! only the outgoing interface's. So with the IPv6 halves on the tunnel
//! alone, a program on a network with IPv6 would not fail at once: its
//! packets would go into the tunnel, from an address the gateway does not
//! know, and it would wait for an answer that never comes. In front of each
//! IPv6 half, at a lower metric, is therefore an `unreachable` route, which
//! refuses the packet with "no route to host" as it is sent. The half behind
//! it is what takes the packet if that route goes.
//!
//! An `unreachable` route belongs to no interface, so unlike the halves it
//! outlives the tunnel device when the service is killed, and IPv6 stays
//! blocked until the service starts again and removes every route with the
//! product's mark.

use std::io;
use std::net::{IpAddr, Ipv6Addr};

use ubc_vpn_core::routes::Ipv4Net;

use super::netlink::{
    self, AF_INET6, AF_UNSPEC, Link, RT_TABLE_DEFAULT, RT_TABLE_LOCAL, RT_TABLE_MAIN, RTM_F_CLONED,
    RTN_UNICAST, RTN_UNREACHABLE, RTNH_F_DEAD, RTNH_F_LINKDOWN, Route, Rule,
};
use super::routes::{self, Dest, is_ours, os, verdict};
use crate::{Error, FULL_TUNNEL_V4, FULL_TUNNEL_V6, Ipv6Block, Result, Verified};

/// The metric of the routes that block IPv6: lower than the kernel's usual
/// 1024, which the halves have, so they come first.
const BLOCK_METRIC: u32 = 1;

fn unreadable<E>(_: E) -> Error {
    Error::Failed("a half that is not a network".to_string())
}

fn halves_v4() -> Result<Vec<Dest>> {
    let half = |text: &&str| text.parse::<Ipv4Net>().map(Dest::from).map_err(unreadable);
    FULL_TUNNEL_V4.iter().map(half).collect()
}

fn halves_v6() -> Result<Vec<Dest>> {
    let half = |text: &&str| {
        let addr = text.strip_suffix("/1").unwrap_or(text);
        let addr = addr.parse::<Ipv6Addr>().map_err(unreadable)?;
        let (addr, len) = (IpAddr::V6(addr), 1);
        Ok(Dest { addr, len })
    };
    FULL_TUNNEL_V6.iter().map(half).collect()
}

/// Whether `route` is one of the product's that block IPv6.
pub(super) fn blocks(route: &Route) -> bool {
    is_ours(route) && route.family == AF_INET6 && route.kind == RTN_UNREACHABLE
}

/// Whether `route` goes straight onto the interface numbered `oif`, and
/// nowhere else.
fn onto(route: &Route, oif: u32) -> bool {
    route.kind == RTN_UNICAST
        && route.oif == Some(oif)
        && route.gateway.is_none()
        && !route.via
        && !route.multipath
}

/// Whether `route` could be an IPv6 leak path past the interface numbered
/// `tunnel` (see [`crate::Routes::full_tunnel_ipv6`]): an IPv6 unicast route
/// in any table, on any other interface or with next hops it does not say,
/// except within link-local, loopback and multicast.
pub(super) fn leaks(route: &Route, tunnel: u32) -> bool {
    let IpAddr::V6(dst) = route.dst else {
        return false;
    };
    let cannot_leave = (dst.is_unicast_link_local() && route.dst_len >= 10)
        || (dst.is_multicast() && route.dst_len >= 8)
        || (dst.is_loopback() && route.dst_len == 128);
    route.kind == RTN_UNICAST
        && route.flags & RTM_F_CLONED == 0
        && route.oif != Some(tunnel)
        && !cannot_leave
}

/// [`crate::Routes::full_tunnel_ipv6`].
pub(super) fn ipv6(tunnel: &Link) -> Result<Ipv6Block> {
    if tunnel.ipv6 {
        return Ok(Ipv6Block::Blocked);
    }
    let table = netlink::routes(AF_INET6).map_err(os)?;
    match table.iter().any(|route| leaks(route, tunnel.index)) {
        true => Err(Error::Unsupported),
        false => Ok(Ipv6Block::NothingToBlock),
    }
}

/// Blocks IPv6 to `dest`, in front of the half there.
fn add_block(dest: Dest) -> Result<()> {
    let there = || -> Result<bool> {
        let table = netlink::routes(AF_INET6).map_err(os)?;
        Ok(table.iter().any(|route| dest.is_of(route) && blocks(route)))
    };
    if there()? {
        return Ok(());
    }
    let block = Route {
        kind: RTN_UNREACHABLE,
        oif: None,
        priority: Some(BLOCK_METRIC),
        ..routes::our_route(dest, 0, None)
    };
    match netlink::add_route(&block) {
        Ok(()) => Ok(()),
        // Somebody added one in the meantime: fine only if it is ours.
        Err(error) if error.raw_os_error() == Some(libc::EEXIST) && there()? => Ok(()),
        Err(error) => Err(os(error)),
    }
}

/// [`crate::Routes::add_full_tunnel`].
pub(super) fn add_halves(tunnel: &Link) -> Result<Ipv6Block> {
    let ipv6 = ipv6(tunnel)?;
    for half in halves_v4()? {
        routes::add(half, tunnel.index, None)?;
    }
    if ipv6 == Ipv6Block::Blocked {
        for half in halves_v6()? {
            routes::add(half, tunnel.index, None)?;
            add_block(half)?;
        }
    }
    Ok(ipv6)
}

/// [`crate::Routes::remove_full_tunnel`]. What blocks IPv6 is on no
/// interface, so it goes even when the tunnel has gone.
pub(super) fn remove_halves(tunnel: &str) -> Result<()> {
    let oif = match routes::link(tunnel) {
        Ok(link) => Some(link.index),
        Err(Error::NotFound) => None,
        Err(error) => return Err(error),
    };
    let mut halves = halves_v4()?;
    halves.extend(halves_v6()?);
    routes::remove(|route| {
        let a_half = halves.iter().any(|half| half.is_of(route));
        a_half && (blocks(route) || oif.is_some_and(|oif| onto(route, oif)))
    })
}

/// The kernel's own rules, each by its place and table: `local`, then
/// `main`, then `default`.
const KERNEL_RULES: [(u32, u32); 3] = [
    (0, RT_TABLE_LOCAL),
    (32_766, RT_TABLE_MAIN),
    (32_767, RT_TABLE_DEFAULT),
];

/// Whether `rule` is one of the kernel's own, told by its place.
fn is_the_kernels(rule: &Rule) -> bool {
    KERNEL_RULES.contains(&(rule.priority, rule.table))
}

/// Whether somebody else already sends all traffic somewhere, or away from
/// the tunnel numbered `tunnel`, judging from the routes and rules listed.
///
/// In the main table that is a half that is not on the tunnel. A table that
/// a rule other than the kernel's own sends packets to may come before the
/// main table, so there a default route counts as well: that is how
/// WireGuard's `wg-quick`, Mullvad and a Tailscale exit node take all
/// traffic. The kernel's tables count too when such a rule asks them, such
/// as `default` put before `main`. Which packets the rule is for (a mark, a
/// source address) does not matter: those it is for would leave past the
/// tunnel.
pub(super) fn foreign_halves(table: &[Route], rules: &[Rule], tunnel: Option<u32>) -> bool {
    let asked = |route: &Route| {
        let (family, table) = (route.family, route.table);
        let other = |rule: &&Rule| rule.family == family && rule.table == table;
        rules.iter().filter(other).any(|rule| !is_the_kernels(rule))
    };
    table.iter().any(|route| {
        let takes_all = match route.table {
            RT_TABLE_MAIN => route.dst_len == 1,
            _ => asked(route) && route.dst_len <= 1,
        };
        takes_all && !blocks(route) && !tunnel.is_some_and(|oif| onto(route, oif))
    })
}

/// Whether another software tunnel (see [`Link::software_tunnel`]) than the
/// one numbered `tunnel` holds a default route, in any table: another VPN
/// that sends all traffic. Full mode's DNS block lets such tunnels through,
/// for their own names, so none may be where every name would go. A default
/// route that does not say its interfaces counts where there is such a
/// tunnel at all.
pub(super) fn default_on_a_tunnel(table: &[Route], links: &[Link], tunnel: Option<u32>) -> bool {
    let others: Vec<u32> = links
        .iter()
        .filter(|link| link.software_tunnel() && Some(link.index) != tunnel)
        .map(|link| link.index)
        .collect();
    table
        .iter()
        .filter(|route| route.dst_len == 0 && route.kind == RTN_UNICAST)
        .any(|route| match route.oif {
            Some(oif) if !route.multipath => others.contains(&oif),
            _ => !others.is_empty(),
        })
}

/// [`crate::Routes::foreign_full_tunnel`].
pub(super) fn foreign(tunnel: &str) -> Result<bool> {
    let oif = match routes::link(tunnel) {
        Ok(link) => Some(link.index),
        Err(Error::NotFound) => None,
        Err(error) => return Err(error),
    };
    let rules = netlink::rules().map_err(os)?;
    let table = netlink::routes(AF_UNSPEC).map_err(os)?;
    let links = routes::links()?;
    Ok(foreign_halves(&table, &rules, oif) || default_on_a_tunnel(&table, &links, oif))
}

/// Whether `route` takes `dest`.
fn takes(route: &Route, dest: Ipv6Addr) -> bool {
    let IpAddr::V6(dst) = route.dst else {
        return false;
    };
    let bits = u32::from(route.dst_len.min(128));
    let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
    (u128::from(dst) ^ u128::from(dest)) & mask == 0
}

/// The main table's routes that win for `dest`: the longest prefix, then
/// the lowest metric. Several when they are equally good, between which the
/// kernel picks as it likes. A route through an interface that is down, or
/// whose link does not work, carries nothing and never wins.
fn winners<'a>(table: &'a [Route], dest: Ipv6Addr, links: &[Link]) -> Vec<&'a Route> {
    let running = |oif: u32| links.iter().any(|l| l.index == oif && l.running());
    let usable: Vec<&Route> = table
        .iter()
        .filter(|route| route.table == RT_TABLE_MAIN && takes(route, dest))
        .filter(|route| route.flags & (RTM_F_CLONED | RTNH_F_DEAD | RTNH_F_LINKDOWN) == 0)
        .filter(|route| route.kind != RTN_UNICAST || route.oif.is_none_or(running))
        .collect();
    let rank = |route: &Route| (u8::MAX - route.dst_len, route.priority.unwrap_or(0));
    let best = usable.iter().map(|route| rank(route)).min();
    usable
        .into_iter()
        .filter(|route| Some(rank(route)) == best)
        .collect()
}

/// The answer to [`crate::Routes::uses_interface_v6`], from the kernel's own
/// choice of route, `lookup`, the IPv6 routes and the interfaces.
///
/// It fails closed, as [`verdict`] does. Routes equally good on `wanted` and
/// elsewhere are `Unknown`, whichever the kernel picked just now. A
/// destination full mode blocks counts as the tunnel's, as it must be
/// refused and go nowhere else: the kernel refuses it, the product's block
/// is the route that wins, and the half behind it is on `wanted`.
pub(super) fn verdict_v6(
    lookup: io::Result<Route>,
    dest: Ipv6Addr,
    wanted: u32,
    table: &[Route],
    links: &[Link],
) -> Verified {
    let winners = winners(table, dest, links);
    let refused = matches!(&lookup, Err(e) if e.raw_os_error() == Some(libc::EHOSTUNREACH));
    if refused && !winners.is_empty() && winners.iter().all(|route| blocks(route)) {
        let running = links.iter().any(|l| l.index == wanted && l.running());
        let half = winners.iter().all(|block| {
            let behind = |route: &&Route| {
                route.table == RT_TABLE_MAIN
                    && (route.dst, route.dst_len) == (block.dst, block.dst_len)
            };
            table.iter().filter(behind).any(|route| onto(route, wanted))
        });
        return match running && half {
            true => Verified::Yes,
            false => Verified::No,
        };
    }
    let (on, off): (Vec<&Route>, Vec<&Route>) =
        winners.iter().partition(|route| route.oif == Some(wanted));
    match verdict(lookup, wanted, links) {
        Verified::Yes if !off.is_empty() => Verified::Unknown,
        Verified::No if !on.is_empty() => Verified::Unknown,
        answer => answer,
    }
}

/// [`crate::Routes::uses_interface_v6`].
pub(super) fn uses_interface_v6(dest: Ipv6Addr, interface: &str) -> Verified {
    let Ok(links) = netlink::links() else {
        return Verified::Unknown;
    };
    let Some(wanted) = links.iter().find(|link| link.name == interface) else {
        // An interface that does not exist is not the one used.
        return Verified::No;
    };
    let Ok(table) = netlink::routes(AF_INET6) else {
        return Verified::Unknown;
    };
    verdict_v6(netlink::route_to(dest), dest, wanted.index, &table, &links)
}
