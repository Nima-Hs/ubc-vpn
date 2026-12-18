//! Checking that what was applied is really in effect. Any answer but "yes"
//! is a failure: "could not tell" is never "probably fine". The one
//! exception is DNS rules that read back exactly but whose use the OS
//! cannot show ([`Verified::Unobservable`]), which is accepted and logged:
//! split DNS, and full mode's catch-all.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ubc_vpn_core::routes::{Ipv4Net, probe_address};
use ubc_vpn_platform::{
    AdapterKind, Dns, FULL_TUNNEL_V4, FULL_TUNNEL_V6, Ipv6Block, PhysicalNetwork, Routes, SplitDns,
    Verified, foreign_name,
};

/// What must be true before a connection is reported as connected.
pub(crate) struct Expected<'a> {
    pub(crate) tunnel: &'a str,
    pub(crate) physical: &'a PhysicalNetwork,
    pub(crate) gateway: Ipv4Addr,
    /// The machine's own address in the tunnel, which rightly goes there.
    pub(crate) address: Ipv4Addr,
    pub(crate) subnets: &'a [Ipv4Net],
    /// `None` when the user chose no DNS domains, so none was set.
    pub(crate) dns: Option<&'a SplitDns>,
    /// The DNS servers with a host route through the tunnel, whether or
    /// not split DNS is set now.
    pub(crate) dns_servers: &'a [Ipv4Addr],
}

/// Why a subnet that is the machine's own address in the tunnel cannot be had.
pub(crate) const OWN_TUNNEL_ADDRESS: &str =
    "is this computer's own address in the tunnel, so its route cannot be checked";

impl Expected<'_> {
    /// The gateway's address and the tunnel's own, which routes of their own
    /// decide, one out of the tunnel and one into it.
    fn hosts(&self) -> [Ipv4Addr; 2] {
        [self.gateway, self.address]
    }
}

/// An address inside `subnet` to test its route with: one the route itself
/// decides. Not in a network the machine is on, nor in any of `others`,
/// where one lies inside `subnet` and so has a more specific route; not
/// the gateway's, which is routed outside the tunnel; and a DNS server's,
/// which has a host route of its own, only when nothing else is left. See
/// [`probe_address`].
fn probe(
    subnet: &Ipv4Net,
    physical: &PhysicalNetwork,
    others: &[Ipv4Net],
    never: [Ipv4Addr; 2],
    dns_servers: &[Ipv4Addr],
) -> Option<Ipv4Addr> {
    // Only routes more specific than `subnet` take part of it from it.
    let inside = others
        .iter()
        .filter(|other| *other != subnet && subnet.contains(other));
    let avoid: Vec<Ipv4Net> = physical.on_link().iter().chain(inside).copied().collect();
    probe_address(subnet, &avoid, &never, dns_servers)
}

/// What the log says when split DNS was set but the OS cannot show whether
/// its resolver took it in.
pub const DNS_UNCONFIRMED: &str = "split DNS is set and reads back exactly, but this system \
    cannot show whether its resolver uses it";

/// How far the checks could confirm the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Confirmed {
    /// Every check answered `Yes`.
    Fully,
    /// Every check answered `Yes` but split DNS, which answered
    /// [`Verified::Unobservable`].
    DnsUnobservable,
}

/// Asks the OS about every chosen subnet, the gateway, each resolver and the
/// split DNS. The error says which check did not pass.
pub(crate) fn verify(
    routes: &dyn Routes,
    dns: &dyn Dns,
    expected: &Expected,
) -> Result<Confirmed, String> {
    let through = |addr, interface| routes.uses_interface(addr, interface) == Verified::Yes;
    for subnet in expected.subnets {
        let inside = probe(
            subnet,
            expected.physical,
            expected.subnets,
            expected.hosts(),
            expected.dns_servers,
        );
        let Some(inside) = inside else {
            if subnet.prefix_len() == 32 && subnet.addr() == expected.address {
                return Err(format!("{subnet} {OWN_TUNNEL_ADDRESS}."));
            }
            return Err(format!(
                "{subnet} cannot be checked: the networks this computer is on and the other \
                 chosen subnets inside it cover all of it."
            ));
        };
        if !through(inside, expected.tunnel) {
            return Err(format!("{subnet} is not routed through the tunnel."));
        }
    }
    if !through(expected.gateway, expected.physical.interface()) {
        return Err("The gateway is not reached through the physical network.".to_string());
    }
    // A subnet inside a network the machine is on takes itself from it, and
    // nothing more.
    let physical = expected.physical;
    for net in physical.on_link() {
        let taken = |subnet: &Ipv4Net| subnet != net && net.contains(subnet);
        if expected.subnets.iter().any(taken) {
            verify_direct(routes, expected, net)?;
            let needed = physical.next_hop().into_iter();
            let needed = needed.chain(physical.dns_servers().into_iter().flatten().copied());
            let needed = needed.chain(physical.own_addresses().iter().copied());
            for addr in needed.filter(|addr| net.contains_addr(*addr)) {
                if routes.uses_interface(addr, expected.tunnel) != Verified::No {
                    return Err(format!(
                        "{addr}, which this computer needs on its own network, goes through \
                         the tunnel."
                    ));
                }
            }
        }
    }
    let Some(split) = expected.dns else {
        return Ok(Confirmed::Fully);
    };
    if split.resolvers.is_empty() {
        return Err("The gateway offered no DNS server for the chosen domains.".to_string());
    }
    for resolver in &split.resolvers {
        if !through(*resolver, expected.tunnel) {
            return Err(format!(
                "DNS server {resolver} is not reached through the tunnel."
            ));
        }
    }
    // The one exception to "yes or nothing": the rules read back exactly,
    // and the OS cannot show more. Routes never get it.
    match dns.split_dns_matches(split) {
        Verified::Yes => Ok(Confirmed::Fully),
        Verified::Unobservable => Ok(Confirmed::DnsUnobservable),
        Verified::No | Verified::Unknown => Err("Split DNS is not in effect.".to_string()),
    }
}

/// Checks that `net`, a network the machine is on, does not go through the
/// tunnel, at several addresses of it: the ones just before and just after
/// each chosen subnet inside it, and one in each quarter of it. An address
/// another route is meant to decide is not asked about: one in a chosen
/// subnet, or the tunnel's own. The quarters are asked about outside any
/// smaller network the machine is on as well, whose route would answer for
/// itself, and somebody's host route at one of the addresses leaves the rest.
/// Anything but "no" is a failure, and so is having nothing to ask.
fn verify_direct(routes: &dyn Routes, expected: &Expected, net: &Ipv4Net) -> Result<(), String> {
    let inside = |other: &&Ipv4Net| **other != *net && net.contains(other);
    let chosen: Vec<Ipv4Net> = expected.subnets.iter().filter(inside).copied().collect();
    let physical = expected.physical;
    let nested = physical.on_link().iter().filter(inside);
    let avoid: Vec<Ipv4Net> = chosen.iter().chain(nested).copied().collect();
    let ours = |addr: &Ipv4Addr| *addr == expected.address;
    // The gateway and the router are asked about by themselves, so they
    // stand for the network only when it has nothing else.
    let others: Vec<Ipv4Addr> = expected
        .hosts()
        .into_iter()
        .chain(physical.next_hop())
        .collect();
    let mut asked: Vec<Ipv4Addr> = quarters(net)
        .into_iter()
        .filter(|part| !avoid.iter().any(|other| other.contains(part)))
        .filter_map(|part| probe_address(&part, &avoid, &others, &[]))
        .collect();
    if asked.is_empty() {
        let last = probe_address(net, &chosen, &[expected.address], &[]);
        asked.extend(last);
    }
    let around = chosen.iter().flat_map(|subnet| {
        let (start, end) = (u32::from(subnet.addr()), u32::from(subnet.last()));
        [start.checked_sub(1), end.checked_add(1)]
    });
    let around = around.flatten().map(Ipv4Addr::from);
    asked.extend(around.filter(|addr| {
        let taken = chosen.iter().any(|subnet| subnet.contains_addr(*addr));
        net.contains_addr(*addr) && !taken && !ours(addr)
    }));
    if asked.is_empty() {
        return Err(format!(
            "{net}, a network this computer is on, cannot be checked: the chosen subnets \
             cover all of it."
        ));
    }
    for addr in asked {
        if routes.uses_interface(addr, expected.tunnel) != Verified::No {
            return Err(format!(
                "{net}, a network this computer is on, goes through the tunnel."
            ));
        }
    }
    Ok(())
}

/// The four equal parts of `net`, or `net` itself when it is too small.
fn quarters(net: &Ipv4Net) -> Vec<Ipv4Net> {
    let len = net.prefix_len() + 2;
    let size = 32u32.checked_sub(u32::from(len)).map(|bits| 1u32 << bits);
    let parts = size.into_iter().flat_map(|size| {
        (0..4).filter_map(move |n| {
            Ipv4Net::new(Ipv4Addr::from(u32::from(net.addr()) + n * size), len).ok()
        })
    });
    let parts: Vec<_> = parts.collect();
    match parts.is_empty() {
        true => vec![*net],
        false => parts,
    }
}

/// Checks that the subnets a change of routes dropped no longer go through
/// the tunnel. One that a route still in `remaining` covers whole is meant
/// to, and is not asked about, unless it is inside a network the machine is
/// on that the kept route is wider than: that network then decides it.
/// Otherwise it is asked about at an address
/// outside every kept route, which would decide that address instead;
/// when there is none, it cannot be checked, which is a failure too.
/// Anything but "no" is a failure: a dropped network the tunnel still
/// carries is not what the user chose.
pub(crate) fn verify_dropped(
    routes: &dyn Routes,
    expected: &Expected,
    dropped: &[Ipv4Net],
    remaining: &[Ipv4Net],
) -> Result<(), String> {
    let tunnel = expected.tunnel;
    for subnet in dropped {
        let on_link = expected.physical.on_link();
        let decides = |kept: &Ipv4Net| {
            let between = |net: &Ipv4Net| net.contains(subnet) && kept.contains(net);
            kept.contains(subnet) && !on_link.iter().any(between)
        };
        if remaining.iter().any(decides) {
            continue;
        }
        let probed = probe(
            subnet,
            expected.physical,
            remaining,
            expected.hosts(),
            expected.dns_servers,
        );
        let Some(inside) = probed else {
            return Err(format!(
                "{subnet} cannot be checked once dropped: the routes kept and the networks \
                 this computer is on cover all of it."
            ));
        };
        if routes.uses_interface(inside, tunnel) != Verified::No {
            return Err(format!("{subnet} still goes through the tunnel."));
        }
    }
    Ok(())
}

/// What the log says when full mode's catch-all was set but the OS cannot
/// show whether its resolver took it in.
pub const CATCH_ALL_UNCONFIRMED: &str = "DNS for every name is set and reads back exactly, but \
    this system cannot show whether its resolver uses it";

/// The address full mode checks each IPv6 half at, in the order of
/// [`FULL_TUNNEL_V6`]. Neither is in a range with a meaning of its own
/// (link-local, unique local, multicast, Teredo, 6to4, documentation), so
/// no more specific route of the machine's is likely to hold it.
const PROBES_V6: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0x4000, 0, 0, 0, 0, 0, 0, 1),
    Ipv6Addr::new(0xc000, 0, 0, 0, 0, 0, 0, 1),
];

/// For each IPv4 half of full mode, an address the half itself decides:
/// outside the networks the machine is on and the chosen subnets, whose
/// routes are more specific; not the gateway's or a DNS server's, which have
/// host routes of their own; and not in "this network", `0.0.0.0/8`, which
/// is not routed.
fn half_probes(expected: &Expected) -> Result<Vec<(Ipv4Net, Ipv4Addr)>, String> {
    let this_network = Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 8).map_err(|e| e.to_string())?;
    let physical = expected.physical.on_link().iter();
    let mut avoid: Vec<Ipv4Net> = physical.chain(expected.subnets).copied().collect();
    avoid.push(this_network);
    let never: Vec<Ipv4Addr> = expected
        .hosts()
        .into_iter()
        .chain(expected.dns_servers.iter().copied())
        .collect();
    let mut probes = Vec::new();
    for half in FULL_TUNNEL_V4 {
        let half: Ipv4Net = half.parse().map_err(|e| format!("{e}"))?;
        let Some(addr) = probe_address(&half, &avoid, &never, &[]) else {
            return Err(format!(
                "{half} cannot be checked: the chosen subnets and the networks this \
                 computer is on cover all of it."
            ));
        };
        probes.push((half, addr));
    }
    Ok(probes)
}

/// What to tell the user when a half of full mode does not go to the
/// tunnel because another adapter holds it: the route to `addr` goes out of
/// an interface that is neither the tunnel nor the physical network's.
/// Another VPN when the adapter is a VPN's kind, and otherwise just another
/// adapter. `None` otherwise, or when the system cannot say, for the usual
/// message.
///
/// The adapter is named by its description, made safe to show, and never
/// by a name the user could have given it.
fn other_adapter(routes: &dyn Routes, addr: IpAddr, expected: &Expected) -> Option<String> {
    let owner = routes.route_owner(addr)?;
    let ours = [expected.tunnel, expected.physical.interface()];
    if ours.contains(&owner.interface.as_str()) {
        return None;
    }
    let name = foreign_name(owner.description.trim());
    let named = match name.as_str() {
        "" => String::new(),
        name => format!(" ({name})"),
    };
    Some(match owner.kind {
        AdapterKind::Tunnel => {
            format!("Another VPN{named} is connected. Disconnect it, then connect again.")
        }
        AdapterKind::Other => format!("Another network adapter{named} carries this traffic."),
    })
}

/// Checks full mode, beside what [`verify`] checks, for the tunnel in
/// `expected`. Every answer must be "yes":
///
/// - an address in each IPv4 half, outside the chosen subnets and the
///   networks the machine is on, goes through the tunnel;
/// - an address in each IPv6 half goes through the tunnel; or, with
///   [`Ipv6Block::NothingToBlock`], there is still nothing to block;
/// - the gateway, the router and each network the machine is on do **not**
///   go through the tunnel. Not "go through the physical interface": a
///   network on an adapter of its own, such as a virtual machine program's
///   host-only network, rightly goes there;
/// - each DNS server goes through the tunnel;
/// - DNS that would leave by anything but a tunnel is blocked, read back
///   from the OS: only [`Verified::Yes`] will do;
/// - the catch-all sends every name to exactly the DNS servers. It may
///   answer [`Verified::Unobservable`], as split DNS may; that is said in
///   the result.
pub(crate) fn verify_full(
    routes: &dyn Routes,
    dns: &dyn Dns,
    expected: &Expected,
    ipv6: Ipv6Block,
) -> Result<Confirmed, String> {
    let tunnel = expected.tunnel;
    let through = |addr| routes.uses_interface(addr, tunnel) == Verified::Yes;
    let outside = |addr| routes.uses_interface(addr, tunnel) == Verified::No;
    for (half, addr) in half_probes(expected)? {
        if !through(addr) {
            let why = || format!("{half} is not routed through the tunnel.");
            return Err(other_adapter(routes, addr.into(), expected).unwrap_or_else(why));
        }
    }
    match ipv6 {
        Ipv6Block::Blocked => {
            for (half, addr) in FULL_TUNNEL_V6.iter().zip(PROBES_V6) {
                if routes.uses_interface_v6(addr, tunnel) != Verified::Yes {
                    let why = || format!("IPv6 is not blocked: {half} does not go to the tunnel.");
                    return Err(other_adapter(routes, addr.into(), expected).unwrap_or_else(why));
                }
            }
        }
        Ipv6Block::NothingToBlock => {
            if routes.full_tunnel_ipv6(tunnel) != Ok(Ipv6Block::NothingToBlock) {
                let why = "IPv6 could leave by another network, and the tunnel cannot block it.";
                return Err(why.to_string());
            }
        }
    }
    let physical = expected.physical;
    if !outside(expected.gateway) {
        return Err("The gateway goes through the tunnel.".to_string());
    }
    let router = physical.next_hop();
    if let Some(router) = router
        && !outside(router)
    {
        return Err(format!("The router {router} goes through the tunnel."));
    }
    for net in physical.on_link() {
        verify_direct(routes, expected, net)?;
    }
    let servers = expected.dns_servers;
    if servers.is_empty() {
        return Err("The gateway offered no DNS server for every name.".to_string());
    }
    for server in servers {
        if !through(*server) {
            return Err(format!(
                "DNS server {server} is not reached through the tunnel."
            ));
        }
    }
    if dns.dns_block_matches(tunnel) != Verified::Yes {
        return Err("DNS outside the tunnel is not blocked.".to_string());
    }
    match dns.catch_all_dns_matches(servers) {
        Verified::Yes => Ok(Confirmed::Fully),
        Verified::Unobservable => Ok(Confirmed::DnsUnobservable),
        Verified::No | Verified::Unknown => Err("DNS for every name is not in effect.".to_string()),
    }
}

/// Checks that full mode is gone after a switch to split: an address in
/// each IPv4 half, outside the chosen subnets and the networks the machine
/// is on, no longer goes through the tunnel; nor does an address in each
/// IPv6 half, when they were blocked (`ipv6`); the catch-all no longer
/// takes every name; and DNS outside the tunnel is no longer blocked, so
/// that names resolve again once the tunnel is gone. Anything but "no" is a
/// failure.
pub(crate) fn verify_full_gone(
    routes: &dyn Routes,
    dns: &dyn Dns,
    expected: &Expected,
    ipv6: Ipv6Block,
) -> Result<(), String> {
    let tunnel = expected.tunnel;
    for (half, addr) in half_probes(expected)? {
        if routes.uses_interface(addr, tunnel) != Verified::No {
            return Err(format!("{half} still goes through the tunnel."));
        }
    }
    if ipv6 == Ipv6Block::Blocked {
        for (half, addr) in FULL_TUNNEL_V6.iter().zip(PROBES_V6) {
            if routes.uses_interface_v6(addr, tunnel) != Verified::No {
                return Err(format!("IPv6 {half} still goes to the tunnel."));
            }
        }
    }
    if dns.catch_all_dns_matches(expected.dns_servers) != Verified::No {
        return Err("DNS for every name still goes to the gateway's servers.".to_string());
    }
    if dns.dns_block_matches(tunnel) != Verified::No {
        return Err("DNS outside the tunnel is still blocked.".to_string());
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../core/src/routes_worlds.rs"]
mod worlds;

#[cfg(test)]
mod tests {
    use ubc_vpn_platform::fake::{Fake, Op, PHYSICAL_INTERFACE};
    use ubc_vpn_platform::suite::Foreign;
    use ubc_vpn_platform::{Dns, Error, Routes};

    use super::*;

    const GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const TUNNEL: &str = "fake0";
    const ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 9);

    /// Applies a correct setup except for what `skip` names, lets `spoil`
    /// change it further, and verifies.
    fn check(skip: &str, spoil: impl FnOnce(&Fake)) -> Result<Confirmed, String> {
        let fake = Fake::new();
        let subnets = ["192.0.2.0/24", "10.255.0.0/24"].map(|s| s.parse::<Ipv4Net>().unwrap());
        let mut split = SplitDns {
            resolvers: vec![Ipv4Addr::new(10, 255, 0, 53)],
            domains: vec!["dept.example.test".to_string()],
        };
        let physical = fake.capture_physical(GATEWAY).unwrap();
        if skip != "gateway route" {
            fake.add_gateway_route(GATEWAY, &physical).unwrap();
        }
        let routed = if skip == "one subnet" { 1 } else { 2 };
        fake.add_tunnel_routes(TUNNEL, &subnets[..routed]).unwrap();
        fake.set_split_dns(TUNNEL, &split).unwrap();
        match skip {
            "resolver route" => split.resolvers = vec![Ipv4Addr::new(198, 51, 100, 53)],
            "resolvers" => split.resolvers.clear(),
            "dns" => fake.clear_split_dns().unwrap(),
            _ => {}
        }
        spoil(&fake);
        let expected = Expected {
            tunnel: TUNNEL,
            physical: &physical,
            gateway: GATEWAY,
            address: ADDRESS,
            subnets: &subnets,
            dns: Some(&split),
            dns_servers: &split.resolvers,
        };
        verify(&fake, &fake, &expected)
    }

    // Security rule: each check stands alone, and every check must answer
    // "yes", except that split DNS may answer "cannot be observed". Removing
    // any one check, letting "could not tell" pass, or letting "cannot be
    // observed" pass for a route makes this test fail.
    #[test]
    fn every_check_must_answer_yes_but_dns_may_be_unobservable() {
        let unknown = |op| move |fake: &Fake| fake.set_failure(op, Some(Error::Unsupported));
        let unobservable = |op| move |fake: &Fake| fake.cannot_observe(op, true);
        let one_route = |dest| move |fake: &Fake| fake.cannot_observe_route_to(dest);
        assert_eq!(check("nothing", |_| {}), Ok(Confirmed::Fully));
        let failures = [
            check("one subnet", |_| {}),
            check("gateway route", |_| {}),
            check("resolver route", |_| {}),
            check("resolvers", |_| {}),
            check("dns", |_| {}),
            check("nothing", unknown(Op::VerifyRoute)),
            check("nothing", unknown(Op::VerifyDns)),
            check("nothing", unobservable(Op::VerifyRoute)),
            // What could not be observed must still read back as set.
            check("dns", unobservable(Op::VerifyDns)),
            // Each route check on its own: the first subnet, the second,
            // the gateway and the resolver.
            check("nothing", one_route(Ipv4Addr::new(192, 0, 2, 2))),
            check("nothing", one_route(Ipv4Addr::new(10, 255, 0, 1))),
            check("nothing", one_route(GATEWAY)),
            check("nothing", one_route(Ipv4Addr::new(10, 255, 0, 53))),
        ];
        let reasons = failures.map(|failure| failure.unwrap_err());
        assert!(
            reasons[0].contains("10.255.0.0/24 is not routed"),
            "{reasons:?}"
        );
        assert!(reasons[1].contains("gateway is not reached"), "{reasons:?}");
        assert!(
            reasons[2].contains("198.51.100.53 is not reached"),
            "{reasons:?}"
        );
        assert!(reasons[3].contains("no DNS server"), "{reasons:?}");
        assert!(reasons[4].contains("Split DNS"), "{reasons:?}");
        assert!(reasons[5].contains("is not routed"), "{reasons:?}");
        assert!(reasons[6].contains("Split DNS"), "{reasons:?}");
        assert!(reasons[7].contains("is not routed"), "{reasons:?}");
        assert!(reasons[8].contains("Split DNS"), "{reasons:?}");
        assert!(
            reasons[9].contains("192.0.2.0/24 is not routed"),
            "{reasons:?}"
        );
        assert!(
            reasons[10].contains("10.255.0.0/24 is not routed"),
            "{reasons:?}"
        );
        assert!(
            reasons[11].contains("gateway is not reached"),
            "{reasons:?}"
        );
        assert!(
            reasons[12].contains("10.255.0.53 is not reached"),
            "{reasons:?}"
        );
        // The one exception, said as such so that the caller can log it.
        let dns = check("nothing", unobservable(Op::VerifyDns));
        assert_eq!(dns, Ok(Confirmed::DnsUnobservable));
    }

    // The gateway may sit inside a chosen subnet, where its own route leads
    // outside the tunnel. The subnet is tested with another address.
    #[test]
    fn a_subnet_is_never_tested_with_the_gateway_address() {
        let net = |s: &str| s.parse::<Ipv4Net>().unwrap();
        let addr = |d| Some(Ipv4Addr::new(192, 0, 2, d));
        let physical = Fake::new().capture_physical(GATEWAY).unwrap();
        let probe = |subnet: &str, gateway| {
            let never = [gateway, ADDRESS];
            probe(&net(subnet), &physical, &[], never, &[])
        };
        assert_eq!(probe("192.0.2.0/24", GATEWAY), addr(2));
        assert_eq!(probe("192.0.2.0/24", Ipv4Addr::LOCALHOST), addr(1));
        assert_eq!(probe("192.0.2.9/32", GATEWAY), addr(9));
        assert_eq!(probe("192.0.2.1/32", GATEWAY), None);
    }

    // The issue's case: a chosen subnet wider than the network the machine
    // is on was tested at an address inside that network, whose own route is
    // more specific and leads to the local network. The subnet is tested
    // outside it, so it is confirmed through the tunnel; and a DNS server,
    // whose host route goes through the tunnel whatever the subnet does, is
    // not the address it is tested with.
    #[test]
    fn a_subnet_is_tested_outside_the_local_network() {
        let fake = Fake::new();
        let physical = fake.capture_physical(GATEWAY).unwrap();
        fake.add_gateway_route(GATEWAY, &physical).unwrap();
        let wide = "192.168.0.0/16".parse::<Ipv4Net>().unwrap();
        fake.add_tunnel_routes(TUNNEL, &[wide]).unwrap();
        let never = [GATEWAY, ADDRESS];
        let inside = probe(&wide, &physical, &[], never, &[]).unwrap();
        assert_eq!(inside, Ipv4Addr::new(192, 168, 1, 0));
        assert_eq!(fake.uses_interface(inside, TUNNEL), Verified::Yes);
        let lan = Ipv4Addr::new(192, 168, 0, 1);
        assert_eq!(fake.uses_interface(lan, TUNNEL), Verified::No);
        let expected = Expected {
            tunnel: TUNNEL,
            physical: &physical,
            gateway: GATEWAY,
            address: ADDRESS,
            subnets: &[wide],
            dns: None,
            dns_servers: &[],
        };
        assert_eq!(verify(&fake, &fake, &expected), Ok(Confirmed::Fully));

        let dns = Ipv4Addr::new(10, 255, 0, 1);
        let small = "10.255.0.0/24".parse::<Ipv4Net>().unwrap();
        let tested = probe(&small, &physical, &[], never, &[dns]);
        assert_eq!(tested, Some(Ipv4Addr::new(10, 255, 0, 2)));
    }

    fn net(text: &str) -> Ipv4Net {
        text.parse().unwrap()
    }

    /// A connection on the fake: the gateway's route, `routed` through the
    /// tunnel, and what `verify` expects of `subnets` and `dns_servers`.
    fn connected(routed: &[Ipv4Net]) -> (Fake, PhysicalNetwork) {
        let fake = Fake::new();
        let physical = fake.capture_physical(GATEWAY).unwrap();
        fake.add_gateway_route(GATEWAY, &physical).unwrap();
        fake.add_tunnel_routes(TUNNEL, routed).unwrap();
        (fake, physical)
    }

    // Security rule: the tunnel's own address goes there whatever the subnet
    // around it does, so it is not what the subnet, or a half of full mode, is
    // checked with: a missing route is seen, and a dropped one that is gone is
    // not called there still.
    #[test]
    fn the_tunnels_own_address_does_not_stand_in_for_a_route() {
        let small = net("10.255.0.0/24");
        let (fake, physical) = connected(&[]);
        for (address, text) in [
            ([10, 255, 0, 1], "10.255.0.1/32"),
            ([1, 0, 0, 0], "1.0.0.0/32"),
        ] {
            fake.add_foreign_route(TUNNEL, net(text));
            let expected = Expected {
                tunnel: TUNNEL,
                physical: &physical,
                gateway: GATEWAY,
                address: address.into(),
                subnets: &[small],
                dns: None,
                dns_servers: &[],
            };
            if address[0] == 10 {
                let missing = verify(&fake, &fake, &expected);
                let words = "10.255.0.0/24 is not routed through the tunnel.";
                assert_eq!(missing, Err(words.into()));
                let dropped = Expected {
                    subnets: &[],
                    ..expected
                };
                let gone = verify_dropped(&fake, &dropped, &[small], &[]);
                assert_eq!(gone, Ok(()));
            } else {
                let probes = half_probes(&expected).unwrap();
                assert!(probes.iter().all(|(_, probe)| *probe != expected.address));
            }
        }
    }

    // A chosen subnet that is the tunnel's own address alone has nothing to be
    // checked with, and the reason says which address it is.
    #[test]
    fn a_subnet_that_is_the_tunnels_own_address_says_so() {
        let host = Ipv4Net::new(ADDRESS, 32).unwrap();
        let (fake, physical) = connected(&[host]);
        let expected = Expected {
            tunnel: TUNNEL,
            physical: &physical,
            gateway: GATEWAY,
            address: ADDRESS,
            subnets: &[host],
            dns: None,
            dns_servers: &[],
        };
        let why = verify(&fake, &fake, &expected).unwrap_err();
        assert_eq!(why, format!("198.18.0.9/32 {OWN_TUNNEL_ADDRESS}."));
    }

    // A dropped subnet wider than the local network is asked about outside
    // it. One whose route is still there is reported, though its first
    // address is in the local network and so never went through the tunnel.
    #[test]
    fn a_dropped_route_still_there_is_seen_outside_the_local_network() {
        let wide = net("192.168.0.0/16");
        let (fake, physical) = connected(&[wide]);
        let expected = Expected {
            tunnel: TUNNEL,
            physical: &physical,
            gateway: GATEWAY,
            address: ADDRESS,
            subnets: &[],
            dns: None,
            dns_servers: &[],
        };
        let still = verify_dropped(&fake, &expected, &[wide], &[]);
        assert_eq!(
            still,
            Err("192.168.0.0/16 still goes through the tunnel.".into())
        );
        fake.remove_tunnel_routes(TUNNEL, &[wide]).unwrap();
        assert_eq!(verify_dropped(&fake, &expected, &[wide], &[]), Ok(()));
    }

    // Security rule: a DNS server's own host route goes through the tunnel
    // whatever the subnet around it does, so it must not be what the subnet
    // is checked with: a subnet whose route is missing is not confirmed.
    #[test]
    fn a_dns_servers_route_does_not_stand_in_for_its_subnet() {
        let dns = Ipv4Addr::new(10, 255, 0, 1);
        let server = net("10.255.0.1/32");
        let (fake, physical) = connected(&[server]);
        let small = net("10.255.0.0/24");
        let expected = Expected {
            tunnel: TUNNEL,
            physical: &physical,
            gateway: GATEWAY,
            address: ADDRESS,
            subnets: &[small],
            dns: None,
            dns_servers: &[dns],
        };
        let checked = verify(&fake, &fake, &expected);
        assert_eq!(
            checked,
            Err("10.255.0.0/24 is not routed through the tunnel.".into())
        );
        fake.add_tunnel_routes(TUNNEL, &[small]).unwrap();
        assert_eq!(verify(&fake, &fake, &expected), Ok(Confirmed::Fully));
    }

    // Two chosen subnets, one inside the other: an address in the inner one
    // proves only the inner route. The outer one is checked outside it, and
    // a missing outer route is seen.
    #[test]
    fn a_subnet_is_tested_outside_the_chosen_subnets_inside_it() {
        let (outer, inner) = (net("10.0.0.0/8"), net("10.0.0.0/24"));
        let (fake, physical) = connected(&[inner]);
        let expected = Expected {
            tunnel: TUNNEL,
            physical: &physical,
            gateway: GATEWAY,
            address: ADDRESS,
            subnets: &[outer, inner],
            dns: None,
            dns_servers: &[],
        };
        let checked = verify(&fake, &fake, &expected);
        assert_eq!(
            checked,
            Err("10.0.0.0/8 is not routed through the tunnel.".into())
        );
        fake.add_tunnel_routes(TUNNEL, &[outer]).unwrap();
        assert_eq!(verify(&fake, &fake, &expected), Ok(Confirmed::Fully));
        // Chosen subnets inside it that cover all of it leave nothing to
        // check it with: that is said, not passed.
        let halves = [net("10.0.0.0/9"), net("10.128.0.0/9")];
        let covered = Expected {
            subnets: &[outer, halves[0], halves[1]],
            ..expected
        };
        fake.add_tunnel_routes(TUNNEL, &halves).unwrap();
        let checked = verify(&fake, &fake, &covered).unwrap_err();
        assert!(
            checked.starts_with("10.0.0.0/8 cannot be checked"),
            "{checked}"
        );
    }

    // A dropped subnet with a kept one inside it is asked about outside the
    // kept one, which would answer for itself. One a kept route covers
    // whole is meant to go through the tunnel, and is not asked about; one
    // that kept routes cover in pieces cannot be checked, and says so.
    #[test]
    fn a_dropped_route_is_tested_outside_the_routes_kept() {
        let (outer, kept) = (net("10.0.0.0/8"), net("10.0.0.0/24"));
        let (fake, physical) = connected(&[outer, kept]);
        let expected = Expected {
            tunnel: TUNNEL,
            physical: &physical,
            gateway: GATEWAY,
            address: ADDRESS,
            subnets: &[kept],
            dns: None,
            dns_servers: &[],
        };
        let still = verify_dropped(&fake, &expected, &[outer], &[kept]);
        assert_eq!(
            still,
            Err("10.0.0.0/8 still goes through the tunnel.".into())
        );
        fake.remove_tunnel_routes(TUNNEL, &[outer]).unwrap();
        assert_eq!(verify_dropped(&fake, &expected, &[outer], &[kept]), Ok(()));

        let wider = net("10.0.0.0/7");
        assert_eq!(verify_dropped(&fake, &expected, &[kept], &[wider]), Ok(()));
        let halves = [net("10.0.0.0/9"), net("10.128.0.0/9")];
        let checked = verify_dropped(&fake, &expected, &[outer], &halves).unwrap_err();
        assert!(
            checked.starts_with("10.0.0.0/8 cannot be checked"),
            "{checked}"
        );
    }

    const WIFI: &str = "10.0.0.0/8";
    const WIFI_ROUTER: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 9);
    const WIFI_DNS: Ipv4Addr = Ipv4Addr::new(10, 8, 8, 8);

    /// Connected on a Wi-Fi that is all of 10.0.0.0/8, with `subnets` chosen;
    /// `spoil` then changes the routes, and the connection is checked.
    fn on_wifi(subnets: &[&str], spoil: impl FnOnce(&Fake)) -> Result<Confirmed, String> {
        on_wifi_at(ADDRESS, subnets, spoil)
    }

    /// The same, on the networks `on_link`.
    fn on_wifi_with(
        on_link: &[Ipv4Net],
        subnets: &[&str],
        spoil: impl FnOnce(&Fake),
    ) -> Result<Confirmed, String> {
        on_wifi_full([GATEWAY, ADDRESS], on_link, subnets, spoil)
    }

    /// The same, with the tunnel's address `address`.
    fn on_wifi_at(
        address: Ipv4Addr,
        subnets: &[&str],
        spoil: impl FnOnce(&Fake),
    ) -> Result<Confirmed, String> {
        on_wifi_full([GATEWAY, address], &[net(WIFI)], subnets, spoil)
    }

    fn on_wifi_full(
        [gateway, address]: [Ipv4Addr; 2],
        on_link: &[Ipv4Net],
        subnets: &[&str],
        spoil: impl FnOnce(&Fake),
    ) -> Result<Confirmed, String> {
        let fake = Fake::new();
        fake.set_router(WIFI_ROUTER);
        fake.set_dns_servers(Some(&[WIFI_DNS]));
        fake.set_local(&[Ipv4Addr::new(10, 1, 2, 3)], on_link);
        let physical = fake.capture_physical(gateway).unwrap();
        fake.add_gateway_route(gateway, &physical).unwrap();
        let subnets: Vec<_> = subnets.iter().map(|text| net(text)).collect();
        fake.add_tunnel_routes(TUNNEL, &subnets).unwrap();
        spoil(&fake);
        let expected = Expected {
            tunnel: TUNNEL,
            physical: &physical,
            gateway,
            address,
            subnets: &subnets,
            dns: None,
            dns_servers: &[],
        };
        verify(&fake, &fake, &expected)
    }

    // The bug, and its two security rules: a subnet inside a wider network
    // the machine is on is proved to go through the tunnel, and the rest of
    // that network, the router and the DNS server among it, is proved not to.
    // Removing any one check, or letting "could not tell" pass, fails here.
    #[test]
    fn a_subnet_inside_the_local_network_takes_itself_and_nothing_more() {
        let campus = ["10.200.7.0/24"];
        assert_eq!(on_wifi(&campus, |_| {}), Ok(Confirmed::Fully));
        let beside = ["10.200.7.0/24", "10.200.8.0/24", "10.0.0.0/24"];
        assert_eq!(on_wifi(&beside, |_| {}), Ok(Confirmed::Fully));
        let foreign =
            |name, text: &'static str| move |fake: &Fake| fake.add_foreign_route(name, net(text));
        let untold = |addr| move |fake: &Fake| fake.cannot_tell_route_to(addr);
        let rest = "10.0.0.0/8, a network this computer is on, goes";
        let needed = "which this computer needs";
        let cases: [(&str, Result<Confirmed, String>); 10] = [
            (
                "is not routed",
                on_wifi(&campus, |f| f.remove_all().unwrap()),
            ),
            (
                "is not routed",
                on_wifi(&campus, foreign("other0", "10.200.7.1/32")),
            ),
            (rest, on_wifi(&campus, foreign(TUNNEL, "10.0.0.0/24"))),
            (rest, on_wifi(&campus, foreign(TUNNEL, "10.200.6.0/24"))),
            (rest, on_wifi(&campus, foreign(TUNNEL, "10.200.8.0/24"))),
            (rest, on_wifi(&campus, untold(Ipv4Addr::new(10, 200, 8, 0)))),
            (
                "10.9.9.9, which",
                on_wifi(&campus, foreign(TUNNEL, "10.9.9.9/32")),
            ),
            (
                "10.8.8.8, which",
                on_wifi(&campus, foreign(TUNNEL, "10.8.8.8/32")),
            ),
            (needed, on_wifi(&campus, untold(WIFI_ROUTER))),
            (needed, on_wifi(&campus, untold(WIFI_DNS))),
        ];
        for (at, (words, checked)) in cases.into_iter().enumerate() {
            let why = checked.unwrap_err();
            assert!(why.contains(words), "{at} {words}: {why}");
        }
        // The machine's own address there.
        let own = on_wifi(&campus, foreign(TUNNEL, "10.1.2.3/32")).unwrap_err();
        assert!(own.starts_with("10.1.2.3, which"), "{own}");
        // A smaller network the machine is on, where a quarter of the Wi-Fi
        // starts, does not answer for that quarter.
        let nested = |fake: &Fake| fake.add_foreign_route("other0", net("10.64.0.0/24"));
        assert_eq!(
            on_wifi_with(&[net(WIFI), net("10.64.0.0/24")], &campus, nested),
            Ok(Confirmed::Fully)
        );
        let lost = on_wifi_with(&[net(WIFI), net("10.64.0.0/24")], &campus, |fake| {
            nested(fake);
            fake.add_foreign_route(TUNNEL, net("10.64.0.0/10"));
        });
        assert!(lost.is_err(), "{lost:?}");
        // The gateway, where a quarter of the Wi-Fi starts, has a route of its
        // own, so it does not answer for that quarter either.
        let gateway = Ipv4Addr::new(10, 64, 0, 1);
        let lost = on_wifi_full([gateway, ADDRESS], &[net(WIFI)], &campus, |fake| {
            fake.add_foreign_route(TUNNEL, net("10.64.0.0/10"));
        });
        assert!(lost.is_err(), "{lost:?}");
        // Subnets beside, inside and around one another, at both ends.
        let beside = [
            "10.0.0.0/24",
            "10.0.1.0/24",
            "10.200.0.0/16",
            "10.200.7.0/24",
            "10.200.7.128/25",
            "10.201.0.0/16",
            "10.255.255.0/24",
        ];
        assert_eq!(on_wifi(&beside, |_| {}), Ok(Confirmed::Fully));
        // The tunnel's own address beside a subnet rightly goes there.
        let ours = |fake: &Fake| {
            fake.add_foreign_route(TUNNEL, net("10.200.8.0/32"));
        };
        let at = |last| Ipv4Addr::new(10, 200, 8, last);
        assert_eq!(on_wifi_at(at(0), &campus, ours), Ok(Confirmed::Fully));
        assert!(on_wifi_at(at(1), &campus, ours).is_err());
        // Somebody's host routes at the addresses asked about, such as
        // another VPN's, and a smaller network the machine is on, change
        // nothing while the Wi-Fi stays direct.
        let strangers = |fake: &Fake| {
            for host in ["10.200.6.255/32", "10.200.8.0/32", "10.0.0.1/32"] {
                fake.add_foreign_route("other-vpn0", net(host));
            }
        };
        assert_eq!(on_wifi(&campus, strangers), Ok(Confirmed::Fully));
        // And cannot hide that it does not.
        for lost in ["10.0.0.0/9", "10.128.0.0/9", "10.64.0.0/10"] {
            let spoil = |fake: &Fake| {
                strangers(fake);
                fake.add_foreign_route(TUNNEL, net(lost));
            };
            assert!(on_wifi(&campus, spoil).is_err(), "{lost}");
        }
        // What lies past the network's own end is not part of it, and may go
        // through the tunnel.
        let end = on_wifi(&["10.255.255.0/24", "11.0.0.0/8"], |_| {});
        assert_eq!(end, Ok(Confirmed::Fully));
        // Subnets that cover the network between them leave nothing to ask.
        let all = on_wifi(&["10.0.0.0/9", "10.128.0.0/9"], |_| {}).unwrap_err();
        assert!(all.contains("cannot be checked"), "{all}");
        // A subnet elsewhere asks nothing of the local network.
        let elsewhere = on_wifi(&["192.0.2.0/24"], untold(WIFI_ROUTER));
        assert_eq!(elsewhere, Ok(Confirmed::Fully));
    }

    // Security rule: a dropped subnet inside a network the machine is on goes
    // direct again, also where a kept route, or a half of full mode, is wider
    // than that network. One a kept route inside that network covers whole is
    // still meant for the tunnel.
    #[test]
    fn a_dropped_route_inside_the_local_network_goes_direct_again() {
        let fake = Fake::new();
        fake.set_local(&[Ipv4Addr::new(10, 1, 2, 3)], &[net(WIFI)]);
        let physical = fake.capture_physical(GATEWAY).unwrap();
        let campus = net("10.200.7.0/24");
        fake.add_tunnel_routes(TUNNEL, &[campus]).unwrap();
        let expected = Expected {
            tunnel: TUNNEL,
            physical: &physical,
            gateway: GATEWAY,
            address: ADDRESS,
            subnets: &[],
            dns: None,
            dns_servers: &[],
        };
        let dropped = |kept: &[&str]| {
            let kept: Vec<_> = kept.iter().map(|text| net(text)).collect();
            verify_dropped(&fake, &expected, &[campus], &kept)
        };
        let still = Err("10.200.7.0/24 still goes through the tunnel.".to_string());
        assert_eq!(dropped(&[]), still);
        assert_eq!(dropped(&["0.0.0.0/1", "128.0.0.0/1"]), still);
        assert_eq!(dropped(&["10.200.0.0/16"]), Ok(()));
        fake.remove_tunnel_routes(TUNNEL, &[campus]).unwrap();
        assert_eq!(dropped(&[]), Ok(()));
        assert_eq!(dropped(&["0.0.0.0/1", "128.0.0.0/1"]), Ok(()));
    }

    // What the rule accepts must also pass its checks, on many made-up
    // machines: the routes are put on the fake exactly as chosen, and no
    // check may call that wrong, in either mode, with the tunnel's address
    // where the checks ask. And the whole of a local network sent into the
    // tunnel must not pass.
    #[test]
    fn what_is_accepted_passes_its_checks_and_a_lost_network_does_not() {
        let (mut passed, mut lost) = (0, 0);
        for seed in 0..6_000 {
            let world = worlds::World::numbered(seed);
            if world.harm().is_some() || covers_itself(&world.subnets) {
                continue;
            }
            let fake = Fake::new();
            fake.set_local(&world.own, &world.on_link);
            fake.set_dns_servers(world.dns.as_deref());
            fake.set_router(world.router.unwrap_or(world.own[0]));
            let physical = fake.capture_physical(world.gateway).unwrap();
            fake.add_gateway_route(world.gateway, &physical).unwrap();
            fake.add_tunnel_routes(TUNNEL, &world.subnets).unwrap();
            // Just after the first subnet, when that is free.
            let beside = u32::from(world.subnets[0].last()).wrapping_add(1);
            let beside = Ipv4Addr::from(beside);
            let free = !world.own.contains(&beside)
                && beside != world.gateway
                && Some(beside) != world.router
                && !world.dns.iter().flatten().any(|server| *server == beside);
            let address = if free { beside } else { ADDRESS };
            let host = Ipv4Net::new(address, 32).unwrap();
            fake.add_foreign_route(TUNNEL, host);
            let expected = Expected {
                tunnel: TUNNEL,
                physical: &physical,
                gateway: world.gateway,
                address,
                subnets: &world.subnets,
                dns: None,
                dns_servers: &[],
            };
            let checked = verify(&fake, &fake, &expected);
            assert_eq!(checked, Ok(Confirmed::Fully), "{seed}: {world:?}");
            for net in physical.on_link() {
                let direct = verify_direct(&fake, &expected, net);
                assert_eq!(direct, Ok(()), "{seed}: {net} {world:?}");
            }
            passed += 1;
            let local = physical.local();
            let part = world.subnets.iter().any(|net| local.strictly_hold(net));
            if !part {
                continue;
            }
            // Each network that gave up a part loses the rest of it too.
            for net in physical.on_link() {
                let gave = world.subnets.iter().any(|s| s != net && net.contains(s));
                let Some(halves) = halves_of(net).filter(|_| gave) else {
                    continue;
                };
                // Smaller local networks may hold all the chosen subnets
                // leave of it: then nothing of it can be lost.
                let smaller = |other: &&Ipv4Net| *other != net && net.contains(other);
                let on_link = physical.on_link().iter();
                let taken = on_link.chain(&world.subnets).filter(smaller);
                let taken: Vec<_> = taken.copied().collect();
                if halves.iter().any(|half| taken.contains(half))
                    || probe_address(net, &taken, &[world.gateway], &[]).is_none()
                {
                    continue;
                }
                for half in halves {
                    fake.add_foreign_route(TUNNEL, half);
                }
                assert!(
                    verify(&fake, &fake, &expected).is_err(),
                    "{seed}: {net} {world:?}"
                );
                for half in halves {
                    fake.remove_foreign_route(TUNNEL, half);
                }
                lost += 1;
            }
        }
        assert!(passed > 500, "{passed} passed");
        assert!(lost > 100, "{lost} lost");
    }

    /// Whether chosen subnets inside one of `subnets` cover all of it: such a
    /// set cannot be checked, whatever the network.
    fn covers_itself(subnets: &[Ipv4Net]) -> bool {
        subnets.iter().any(|subnet| {
            let inside = |other: &&Ipv4Net| *other != subnet && subnet.contains(other);
            let others: Vec<_> = subnets.iter().filter(inside).copied().collect();
            !others.is_empty() && probe_address(subnet, &others, &[], &[]).is_none()
        })
    }

    fn halves_of(net: &Ipv4Net) -> Option<[Ipv4Net; 2]> {
        let len = net.prefix_len() + 1;
        let bits = 32u32.checked_sub(u32::from(len))?;
        let middle = u32::from(net.addr()) | (1 << bits);
        let half = |addr| Ipv4Net::new(addr, len).ok();
        Some([half(net.addr())?, half(Ipv4Addr::from(middle))?])
    }

    const SERVER: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 53);
    const HOME_ROUTER: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);

    /// Full mode applied correctly on a home network with two host-only
    /// networks on adapters of their own, all made up; `spoil` then changes
    /// it, and full mode is checked.
    fn check_full(spoil: impl FnOnce(&Fake)) -> Result<Confirmed, String> {
        let fake = Fake::new();
        fake.set_router(HOME_ROUTER);
        let own = [Ipv4Addr::new(10, 200, 0, 10)];
        fake.set_local(&own, &[net("10.200.0.0/24")]);
        fake.add_adapter_network("fake-host1", net("172.31.130.0/24"));
        fake.add_adapter_network("fake-host2", net("172.31.140.0/24"));
        let physical = fake.capture_physical(GATEWAY).unwrap();
        fake.add_gateway_route(GATEWAY, &physical).unwrap();
        let subnets = [net("192.0.2.0/24")];
        let routed = [subnets[0], net("10.255.0.53/32")];
        fake.add_tunnel_routes(TUNNEL, &routed).unwrap();
        fake.block_dns(TUNNEL).unwrap();
        let ipv6 = fake.add_full_tunnel(TUNNEL).unwrap();
        fake.set_catch_all_dns(&[SERVER]).unwrap();
        spoil(&fake);
        let expected = Expected {
            tunnel: TUNNEL,
            physical: &physical,
            gateway: GATEWAY,
            address: ADDRESS,
            subnets: &subnets,
            dns: None,
            dns_servers: &[SERVER],
        };
        verify_full(&fake, &fake, &expected, ipv6)
    }

    // Security rule: each check of full mode stands alone, and every one
    // must answer as required: "yes" for what goes through the tunnel, and
    // "no", not "could not tell", for what must not. Removing any one
    // check, or letting "could not tell" or "cannot be observed" pass for a
    // route, makes this test fail. The host-only networks are on adapters
    // of their own, so they are checked as "not the tunnel", not as "the
    // physical interface".
    #[test]
    fn every_full_mode_check_must_answer_as_required() {
        assert_eq!(check_full(|_| {}), Ok(Confirmed::Fully));
        let foreign =
            |dest: &'static str| move |fake: &Fake| fake.add_foreign_route(TUNNEL, net(dest));
        let elsewhere =
            |dest: &'static str| move |fake: &Fake| fake.add_foreign_route("other0", net(dest));
        let untold = |dest: Ipv4Addr| move |fake: &Fake| fake.cannot_tell_route_to(dest);
        let unobserved = |dest: Ipv4Addr| move |fake: &Fake| fake.cannot_observe_route_to(dest);
        let cases: [(&str, Result<Confirmed, String>); 18] = [
            (
                "DNS outside the tunnel is not blocked",
                check_full(|fake| fake.set_foreign_block(true)),
            ),
            (
                "DNS outside the tunnel is not blocked",
                check_full(Fake::tamper_with_dns_block),
            ),
            (
                "DNS outside the tunnel is not blocked",
                check_full(|fake| fake.set_failure(Op::VerifyDnsBlock, Some(Error::Unsupported))),
            ),
            (
                "Another VPN (other0 adapter) is connected.",
                check_full(elsewhere("1.0.0.0/8")),
            ),
            (
                "Another VPN (other0 adapter) is connected.",
                check_full(elsewhere("128.0.0.0/8")),
            ),
            (
                "0.0.0.0/1 is not routed",
                check_full(|fake| fake.add_foreign_route(PHYSICAL_INTERFACE, net("1.0.0.0/8"))),
            ),
            (
                "Another VPN (other0 adapter) is connected.",
                check_full(|fake| {
                    fake.add_route_v6("other0", Ipv6Addr::new(0x4000, 0, 0, 0, 0, 0, 0, 0), 2)
                }),
            ),
            (
                "0.0.0.0/1 is not routed",
                check_full(unobserved(Ipv4Addr::new(1, 0, 0, 0))),
            ),
            (
                "IPv6 is not blocked",
                check_full(|fake| fake.cannot_observe(Op::VerifyRouteV6, true)),
            ),
            (
                "The router 10.200.0.1 goes",
                check_full(foreign("10.200.0.1/32")),
            ),
            (
                "The router 10.200.0.1 goes",
                check_full(untold(HOME_ROUTER)),
            ),
            (
                "10.200.0.0/24, a network",
                check_full(foreign("10.200.0.2/32")),
            ),
            (
                "172.31.130.0/24, a network",
                check_full(foreign("172.31.130.0/25")),
            ),
            (
                "172.31.140.0/24, a network",
                check_full(foreign("172.31.140.0/25")),
            ),
            (
                "DNS server 10.255.0.53",
                check_full(elsewhere("10.255.0.53/32")),
            ),
            (
                "DNS for every name",
                check_full(|fake| fake.set_foreign_catch_all(true)),
            ),
            (
                "DNS for every name",
                check_full(|fake| {
                    fake.set_failure(Op::VerifyCatchAllDns, Some(Error::Unsupported))
                }),
            ),
            ("The gateway goes", check_full(untold(GATEWAY))),
        ];
        for (words, checked) in cases {
            let Err(why) = checked else {
                panic!("not refused: {words}")
            };
            assert!(why.starts_with(words), "{words}: {why}");
        }
        // The one exception, said as such so that the caller can log it.
        let unobservable = check_full(|fake| fake.cannot_observe(Op::VerifyCatchAllDns, true));
        assert_eq!(unobservable, Ok(Confirmed::DnsUnobservable));
    }

    // A half held by another adapter names another VPN only when the
    // adapter is a VPN's kind, and names an adapter only by its description,
    // made safe to show: never by a name the user gave it, never with a
    // folder or a line break of another program's.
    #[test]
    fn another_adapter_is_named_by_its_kind_and_its_safe_description() {
        let said = |description: &str, kind| {
            let spoil = |fake: &Fake| {
                fake.add_foreign_route("Made-up renamed", net("1.0.0.0/8"));
                fake.set_adapter("Made-up renamed", description, kind);
            };
            check_full(spoil).unwrap_err()
        };
        let vpn = said("Example VPN Adapter", AdapterKind::Tunnel);
        assert!(
            vpn.starts_with("Another VPN (Example VPN Adapter) is connected."),
            "{vpn}"
        );
        let card = said("Example Wired Card", AdapterKind::Other);
        let expected = "Another network adapter (Example Wired Card) carries this traffic.";
        assert_eq!(card, expected);
        let nameless = said(" ", AdapterKind::Tunnel);
        assert!(
            nameless.starts_with("Another VPN is connected."),
            "{nameless}"
        );
        let unsafe_text = said("C:\\Users\\Made Up\\x.sys\nforged", AdapterKind::Other);
        assert!(
            !unsafe_text.contains("Made Up") && !unsafe_text.contains('\n'),
            "{unsafe_text}"
        );
        for message in [vpn, card, nameless, unsafe_text] {
            assert!(!message.contains("renamed"), "{message}");
        }
    }

    // Security rule: with nothing to block, the check asks again, and an
    // IPv6 leak path that appeared since fails it; the IPv6 halves, which
    // were not added, are not asked about.
    #[test]
    fn nothing_to_block_is_asked_again() {
        let set_up = |fake: &Fake| fake.set_ipv6(false, false);
        let fake = Fake::new();
        set_up(&fake);
        let physical = fake.capture_physical(GATEWAY).unwrap();
        fake.add_gateway_route(GATEWAY, &physical).unwrap();
        fake.add_tunnel_routes(TUNNEL, &[net("10.255.0.53/32")])
            .unwrap();
        fake.block_dns(TUNNEL).unwrap();
        let ipv6 = fake.add_full_tunnel(TUNNEL).unwrap();
        assert_eq!(ipv6, Ipv6Block::NothingToBlock);
        fake.set_catch_all_dns(&[SERVER]).unwrap();
        let expected = Expected {
            tunnel: TUNNEL,
            physical: &physical,
            gateway: GATEWAY,
            address: ADDRESS,
            subnets: &[],
            dns: None,
            dns_servers: &[SERVER],
        };
        assert_eq!(
            verify_full(&fake, &fake, &expected, ipv6),
            Ok(Confirmed::Fully)
        );
        assert!(!fake.calls().contains(&Op::VerifyRouteV6));
        fake.set_ipv6(false, true);
        let why = verify_full(&fake, &fake, &expected, ipv6).unwrap_err();
        assert!(why.starts_with("IPv6 could leave"), "{why}");
    }

    // Security rule: once full mode is removed, an address in each half no
    // longer goes through the tunnel, nor does IPv6, and the catch-all is
    // gone. Anything left fails the check.
    #[test]
    fn full_mode_must_be_gone_after_a_switch_to_split() {
        let gone = |spoil: &dyn Fn(&Fake)| {
            let fake = Fake::new();
            let physical = fake.capture_physical(GATEWAY).unwrap();
            fake.add_gateway_route(GATEWAY, &physical).unwrap();
            spoil(&fake);
            let expected = Expected {
                tunnel: TUNNEL,
                physical: &physical,
                gateway: GATEWAY,
                address: ADDRESS,
                subnets: &[],
                dns: None,
                dns_servers: &[SERVER],
            };
            verify_full_gone(&fake, &fake, &expected, Ipv6Block::Blocked)
        };
        assert_eq!(gone(&|_| {}), Ok(()));
        type Spoil<'a> = &'a dyn Fn(&Fake);
        let cases: [(&str, Spoil); 7] = [
            ("DNS outside the tunnel is still blocked", &|fake| {
                fake.block_dns(TUNNEL).unwrap();
            }),
            ("DNS outside the tunnel is still blocked", &|fake| {
                fake.set_failure(Op::VerifyDnsBlock, Some(Error::Unsupported));
            }),
            ("0.0.0.0/1 still", &|fake| {
                fake.add_foreign_route(TUNNEL, net("1.0.0.0/8"))
            }),
            ("128.0.0.0/1 still", &|fake| {
                fake.add_foreign_route(TUNNEL, net("128.0.0.0/8"))
            }),
            ("IPv6 ::/1 still", &|fake| {
                fake.add_full_tunnel(TUNNEL).unwrap();
                fake.add_foreign_route("other0", net("0.0.0.0/1"));
                fake.add_foreign_route("other0", net("128.0.0.0/1"));
            }),
            ("DNS for every name still", &|fake| {
                fake.set_catch_all_dns(&[SERVER]).unwrap();
            }),
            ("0.0.0.0/1 still", &|fake| {
                fake.cannot_tell_route_to(Ipv4Addr::new(1, 0, 0, 0));
            }),
        ];
        for (words, spoil) in cases {
            let Err(why) = gone(spoil) else {
                panic!("not refused: {words}")
            };
            assert!(why.starts_with(words), "{words}: {why}");
        }
    }
}
