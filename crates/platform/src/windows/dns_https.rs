//! Whether Windows would ask a resolver outside the tunnel over HTTPS, which
//! the DNS block does not see.
//!
//! The catch-all takes every name but those of somebody else's more specific
//! name-resolution rules. Windows asks such a rule's server over HTTPS when it
//! knows the server by [`KNOWN`]. Reads only.

use std::net::IpAddr;

use super::dns_block::Interface;
use crate::DnsBlock;

/// Where Windows keeps the servers it knows to answer over HTTPS, one key
/// each, named by its address. Microsoft documents the list, not this key.
pub(super) const KNOWN: &str =
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DohWellKnownServers";

/// The longest prefix that full mode's halves beat or equal: a default
/// route's or a half's own. A route with a longer one beats them.
const HALF_PREFIX_LEN: u8 = 1;

/// A route of the system's table.
#[derive(Debug, Clone, Copy)]
pub(super) struct Route {
    pub(super) network: IpAddr,
    pub(super) prefix_len: u8,
    pub(super) interface: u64,
}

impl Route {
    fn covers(&self, addr: IpAddr) -> bool {
        let (network, addr, bits) = match (self.network, addr) {
            (IpAddr::V4(network), IpAddr::V4(addr)) => {
                let wide = |one: std::net::Ipv4Addr| u128::from(one.to_bits()) << 96;
                (wide(network), wide(addr), 32)
            }
            (IpAddr::V6(network), IpAddr::V6(addr)) => (network.to_bits(), addr.to_bits(), 128),
            _ => return false,
        };
        let len = u32::from(self.prefix_len.min(bits));
        let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
        network & mask == addr & mask
    }
}

/// Whether one of `servers` that is in `known` would be reached around the
/// halves, by an interface that is not in `free`.
///
/// Any route that could does, not only the best one: a wrong yes refuses full
/// mode, and a wrong no would leak names.
pub(super) fn asks_outside(
    servers: &[IpAddr],
    known: &[IpAddr],
    routes: &[Route],
    free: &[u64],
) -> bool {
    let goes_around = |addr: IpAddr| {
        routes.iter().any(|route| {
            route.prefix_len > HALF_PREFIX_LEN
                && !free.contains(&route.interface)
                && route.covers(addr)
        })
    };
    let mut asked = servers.iter().filter(|addr| known.contains(addr));
    asked.any(|addr| goes_around(*addr))
}

/// What [`crate::Dns::dns_block_possible`] answers on Windows: `lists` are
/// the server lists of somebody else's name-resolution rules, `known` the
/// servers Windows asks over HTTPS, and only layer-3 tunnels of `interfaces`
/// are let through.
pub(super) fn answer(
    lists: &[String],
    known: &[IpAddr],
    interfaces: &[Interface],
    routes: &[Route],
) -> DnsBlock {
    let asked: Vec<IpAddr> = lists.iter().flat_map(|list| servers_in(list)).collect();
    let tunnels = interfaces.iter().filter(|one| one.is_layer3_tunnel());
    let free: Vec<u64> = tunnels.map(|one| one.luid).collect();
    match asks_outside(&asked, known, routes, &free) {
        true => DnsBlock::OtherPort,
        false => DnsBlock::Possible,
    }
}

/// The addresses in a rule's list of servers.
pub(super) fn servers_in(list: &str) -> Vec<IpAddr> {
    let parts = list.split([';', ',', ' ']);
    parts.filter_map(|part| part.trim().parse().ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CARD: u64 = 6;
    const TUNNEL: u64 = 53;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn route(network: &str, prefix_len: u8, interface: u64) -> Route {
        Route {
            network: ip(network),
            prefix_len,
            interface,
        }
    }

    // Security rule: a resolver that Windows asks over HTTPS, and that a
    // route more specific than the halves reaches, takes names out of the
    // tunnel where the block cannot see them.
    #[test]
    fn a_known_server_on_a_route_around_the_halves_is_outside() {
        for (server, around) in [
            ("192.0.2.53", route("192.0.2.0", 24, CARD)),
            ("192.0.2.53", route("192.0.2.53", 32, CARD)),
            ("192.0.2.53", route("192.0.0.0", 2, CARD)),
            ("2001:db8::53", route("2001:db8::", 64, CARD)),
        ] {
            let server = [ip(server)];
            assert!(
                asks_outside(&server, &server, &[around], &[TUNNEL]),
                "{around:?}"
            );
        }
    }

    #[test]
    fn one_the_halves_or_a_tunnel_carry_is_not() {
        for (server, route) in [
            ("192.0.2.53", route("0.0.0.0", 0, CARD)),
            ("192.0.2.53", route("128.0.0.0", 1, CARD)),
            ("192.0.2.53", route("192.0.2.0", 24, TUNNEL)),
            ("192.0.2.53", route("198.51.100.0", 24, CARD)),
            ("192.0.2.53", route("::", 64, CARD)),
            ("2001:db8::53", route("2001:db8:1::", 64, CARD)),
        ] {
            let server = [ip(server)];
            assert!(
                !asks_outside(&server, &server, &[route], &[TUNNEL]),
                "{route:?}"
            );
        }
    }

    // One that Windows asks on port 53 is blocked there.
    #[test]
    fn a_server_not_known_for_https_is_not() {
        let lan = [route("192.0.2.0", 24, CARD)];
        let (server, known) = ([ip("192.0.2.53")], [ip("192.0.2.54")]);
        assert!(!asks_outside(&server, &known, &lan, &[TUNNEL]));
    }

    fn interface(luid: u64, kind: u32, medium: i32) -> Interface {
        Interface {
            luid,
            kind,
            medium,
            physical_medium: 0,
            tunnel_type: 0,
            is_physical: false,
        }
    }

    /// A card, a Wintun-like tunnel and a TAP device.
    fn interfaces() -> [Interface; 3] {
        [
            interface(CARD, 6, 0),
            interface(TUNNEL, 53, 19),
            interface(TAP, 53, 0),
        ]
    }

    const TAP: u64 = 54;

    fn lists(servers: &str) -> Vec<String> {
        vec!["nonsense".to_string(), servers.to_string()]
    }

    // Security rule: full mode is refused when somebody else's rule names a
    // server Windows asks over HTTPS and a route around the halves by
    // anything but a layer-3 tunnel reaches it.
    #[test]
    fn the_answer_is_other_port_when_a_known_server_is_reached_around_the_tunnel() {
        let known = [ip("192.0.2.53"), ip("2001:db8::53")];
        for (servers, route) in [
            ("192.0.2.53", route("192.0.2.53", 32, CARD)),
            ("198.51.100.1;192.0.2.53", route("192.0.2.0", 24, CARD)),
            ("2001:db8::53", route("2001:db8::", 64, CARD)),
            // A TAP device is not let through.
            ("192.0.2.53", route("192.0.2.0", 24, TAP)),
        ] {
            let found = answer(&lists(servers), &known, &interfaces(), &[route]);
            assert_eq!(found, DnsBlock::OtherPort, "{servers} {route:?}");
        }
    }

    #[test]
    fn the_answer_is_possible_otherwise() {
        let known = [ip("192.0.2.53")];
        let lan = route("192.0.2.0", 24, CARD);
        for (servers, route) in [
            // No rule names a server.
            ("", lan),
            // Not one Windows asks over HTTPS.
            ("192.0.2.54", lan),
            // Reached by a layer-3 tunnel.
            ("192.0.2.53", route("192.0.2.0", 24, TUNNEL)),
            // Only around the default route, which the halves beat.
            ("192.0.2.53", route("0.0.0.0", 0, CARD)),
        ] {
            let found = answer(&lists(servers), &known, &interfaces(), &[route]);
            assert_eq!(found, DnsBlock::Possible, "{servers} {route:?}");
        }
    }

    #[test]
    fn a_rules_servers_are_read_from_its_list() {
        let servers = servers_in("192.0.2.53;2001:db8::53; nonsense");
        assert_eq!(servers, [ip("192.0.2.53"), ip("2001:db8::53")]);
    }
}
