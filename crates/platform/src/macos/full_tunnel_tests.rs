//! Tests of full mode on macOS. Its check of IPv6 routes is written; what
//! changes routes or DNS is not, and must say so.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::route_socket::{self, Interface, Route, Route6};
use super::routes::{OURS, Tables, through, winners};
use super::routes_tests::{UP, dumped, interface, link};
use crate::journal::Prefix;
use crate::{Error, Mode, Platform, Verified};

const DST: libc::c_int = libc::RTA_DST;
const GATEWAY: libc::c_int = libc::RTA_GATEWAY;
const NETMASK: libc::c_int = libc::RTA_NETMASK;

fn prefix(text: &str) -> Prefix {
    text.parse().expect("a prefix")
}

fn ip6(text: &str) -> Ipv6Addr {
    text.parse().expect("an address")
}

/// A `sockaddr_in6`, whole at 28 bytes, or cut short as a dump's netmasks
/// are.
fn inet6(addr: &str, length: usize) -> Vec<u8> {
    let mut bytes = vec![length as u8, libc::AF_INET6 as u8, 0, 0, 0, 0, 0, 0];
    bytes.extend_from_slice(&ip6(addr).octets());
    bytes.resize(28, 0);
    bytes.truncate(length);
    bytes
}

fn route6(dest: &str, index: u16, flags: libc::c_int) -> Route6 {
    Route {
        dest: prefix(dest),
        index,
        router: None,
        flags: libc::RTF_UP | flags,
    }
}

// ---------------------------------------------------------------------------
// Made-up tables: these need nothing.

#[test]
fn reads_a_dump_of_the_ipv6_table() {
    const UG: libc::c_int = libc::RTF_UP | libc::RTF_GATEWAY;
    const HOST: libc::c_int = libc::RTF_UP | libc::RTF_HOST;
    let default = (DST, inet6("::", 28));
    let lan = (DST, inet6("2001:db8:1::", 28));
    let (on_link, none) = ((GATEWAY, link(4)), (NETMASK, inet6("::", 0)));
    let router = (GATEWAY, inet6("fe80:4::1", 28));
    let short = (NETMASK, inet6("ffff:ffff:ffff::", 14));
    let good = [
        dumped(UG, 4, &[default, router, none]),
        dumped(libc::RTF_UP, 4, &[lan.clone(), on_link.clone(), short]),
        dumped(HOST, 4, &[(DST, inet6("2001:db8::7", 28)), on_link.clone()]),
    ]
    .concat();
    let mut want = [
        route6("::/0", 4, libc::RTF_GATEWAY),
        route6("2001:db8:1::/48", 4, 0),
        route6("2001:db8::7/128", 4, libc::RTF_HOST),
    ];
    want[0].router = Some(ip6("fe80:4::1"));
    assert_eq!(route_socket::parse_table6(&good).as_deref(), Ok(&want[..]));

    // Security rule: a table that cannot be read whole is not read at all:
    // a destination cut short or of another family, a mask with a gap, a
    // router that is not an IPv6 address.
    let gap = (NETMASK, inet6("ffff:0:ffff::", 28));
    let mut other_family = inet6("2001:db8::7", 28);
    other_family[1] = libc::AF_INET as u8;
    let bad = [
        dumped(HOST, 4, &[(DST, inet6("2001:db8::7", 20)), on_link.clone()]),
        dumped(HOST, 4, &[(DST, link(4)), on_link.clone()]),
        dumped(HOST, 4, &[(DST, other_family), on_link.clone()]),
        dumped(
            libc::RTF_UP,
            4,
            &[lan.clone(), on_link.clone(), gap.clone()],
        ),
        // Nothing of this one is past the gap.
        dumped(
            libc::RTF_UP,
            4,
            &[(DST, inet6("2001::", 28)), on_link.clone(), gap],
        ),
        dumped(UG, 4, &[lan, on_link]),
    ];
    for (n, bad) in bad.iter().enumerate() {
        let read = route_socket::parse_table6(&[good.as_slice(), bad].concat());
        assert!(matches!(read, Err(Error::Failed(_))), "case {n}: {read:?}");
    }
}

// The interfaces of the made-up tables: `en0`, the tunnel and one that is
// down.
fn interfaces() -> Vec<Interface> {
    vec![
        interface("en0", 4, UP | libc::IFF_BROADCAST),
        interface("utun5", 9, UP | libc::IFF_POINTOPOINT),
        interface("en1", 5, libc::IFF_BROADCAST),
    ]
}

// Security rule: scoped and cloned IPv6 routes decide nothing, the longest
// prefix of the rest does, and a route out of a down interface never
// counts; a table that cannot be read, and a tie, is `Unknown`.
#[test]
fn the_ipv6_check_judges_the_routes_that_count() {
    let table = [
        route6("::/0", 4, 0),
        route6("::/1", 9, OURS),
        route6("8000::/1", 9, libc::RTF_IFSCOPE),
        route6("2001:db8:1::/48", 4, 0),
        route6("2001:db8:2::1/128", 4, libc::RTF_WASCLONED),
        route6("2001:db8:3::/48", 5, 0),
    ];
    let via = |dest: &str| {
        let winners = winners(&table, &interfaces(), ip6(dest));
        winners.iter().map(|r| r.index).collect::<Vec<_>>()
    };
    assert_eq!(via("4000::1"), [9]);
    assert_eq!(via("c000::1"), [4], "a scoped route decided");
    assert_eq!(via("2001:db8:1::1"), [4], "the longest prefix");
    assert_eq!(via("2001:db8:2::1"), [9], "a cloned route decided");
    assert_eq!(via("2001:db8:3::1"), [9], "a down interface's decided");
    let check = |table: &[Route6], dest: &str| {
        let read: Tables<_, _> = Ok((table.to_vec(), interfaces()));
        through(read, ip6(dest), "utun5")
    };
    assert_eq!(check(&table, "4000::1"), Verified::Yes);
    assert_eq!(check(&table, "c000::1"), Verified::No);
    let tie = [route6("::/1", 9, 0), route6("::/1", 4, 0)];
    assert_eq!(check(&tie, "4000::1"), Verified::Unknown);
    let unread: Tables<Prefix, Ipv6Addr> = Err(Error::PermissionDenied);
    assert_eq!(through(unread, ip6("4000::1"), "utun5"), Verified::Unknown);
}

#[test]
fn full_mode_is_not_implemented_yet() {
    let unsupported = Some(Error::Unsupported);
    let resolver = Ipv4Addr::new(192, 0, 2, 1);
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let modes = [
        Mode::Installed,
        #[cfg(feature = "dev-mode")]
        Mode::Dev,
    ];
    for mode in modes {
        let native = Platform::native(mode).expect("a platform");
        let (routes, dns) = (native.routes, native.dns);
        assert_eq!(routes.add_full_tunnel("tun0").err(), unsupported);
        assert_eq!(routes.full_tunnel_ipv6("tun0").err(), unsupported);
        assert_eq!(routes.remove_full_tunnel("tun0").err(), unsupported);
        assert_eq!(routes.foreign_full_tunnel("tun0").err(), unsupported);
        assert_eq!(routes.uses_interface_v6(v6, "utun999"), Verified::No);
        assert_eq!(dns.set_catch_all_dns(&[resolver]).err(), unsupported);
        assert_eq!(dns.clear_catch_all_dns().err(), unsupported);
        assert_eq!(dns.foreign_catch_all().err(), unsupported);
        let matches = dns.catch_all_dns_matches(&[resolver]);
        assert_eq!(matches, Verified::Unknown);
    }
}
