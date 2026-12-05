//! Tests of full mode's routes on macOS.
//!
//! The first ones read made-up tables and need nothing. The rest run as the
//! routing tests do (see `routes_tests.rs`): as root, each in a process of
//! its own, taking turns with those. CI requires their names, in
//! `.github/ran/platform-unix/macos/full-tunnel.txt`.
//!
//! While the halves are in place every connection of the machine goes to a
//! device nobody reads, so each test keeps them for as short a time as it
//! can. They go with the device when the test's process ends, however it
//! ends.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use super::route_socket::{self, Change, Interface, Route, Route6};
use super::routes::{
    MacRoutes, OURS, Present, TABLE6_FAILS, Tables, counts, foreign_half, halves, ipv6_block,
    present, through, winners,
};
use super::routes_tests::{
    Cleanup, Outsider, UP, Utun, alone_as_root_in, dumped, find, index_of, interface, ip,
    journal_rows, link, net, say, state_dir, utun,
};
use crate::journal::{Prefix, Row};
use crate::suite::{self, Foreign};
use crate::{Error, Ipv6Block, Mode, Platform, Routes, Verified};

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

// What this code asks the kernel for reads back as the half it meant,
// marked, straight onto the device, with a netmask.
#[test]
fn an_ipv6_route_message_holds_the_half_it_was_made_for() {
    let cases = [
        ("::/1", Change::Add, libc::RTM_ADD),
        ("8000::/1", Change::Delete, libc::RTM_DELETE),
    ];
    for (half, change, kind) in cases {
        let Prefix::V6(addr, len) = prefix(half) else {
            panic!("{half}")
        };
        let message = route_socket::message6(change, (addr, len), 7, OURS);
        let want = [route6(half, 7, libc::RTF_STATIC | OURS)];
        let read = route_socket::parse_table6(&message);
        assert_eq!(read.as_deref(), Ok(&want[..]));
        // SAFETY: a message starts with a whole header; copied out.
        let header: libc::rt_msghdr = unsafe { std::ptr::read_unaligned(message.as_ptr().cast()) };
        assert_eq!(header.rtm_addrs, DST | GATEWAY | NETMASK);
        assert_eq!(libc::c_int::from(header.rtm_type), kind);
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

// Security rule: with IPv6 off on the tunnel, any IPv6 route elsewhere that
// the halves would have taken is a leak path, whether its interface is up or
// down; link-local, loopback and multicast ones, scoped and cloned ones, and
// the tunnel's own are not. With IPv6 on, the halves block it all.
#[test]
fn ipv6_is_refused_only_when_it_could_leak() {
    let harmless = [
        route6("fe80:4::/64", 4, 0),
        route6("fe80::/10", 4, 0),
        route6("::1/128", 1, 0),
        route6("ff00::/8", 4, 0),
        route6("ff02:4::/32", 4, 0),
        route6("::/0", 4, libc::RTF_IFSCOPE),
        route6("2001:db8::1/128", 4, libc::RTF_WASCLONED),
        route6("2001:db8::/32", 9, 0),
    ];
    let nothing = Ok(Ipv6Block::NothingToBlock);
    assert_eq!(ipv6_block(true, &harmless, 9), nothing);
    let leaks = [
        route6("::/0", 4, 0),
        route6("2001:db8:1::/48", 4, 0),
        // Teredo's, one on a down interface, and two wider than link-local:
        // one beside it, and one holding it, which is not local either.
        route6("2001::/32", 4, 0),
        route6("2001:db8:1::/48", 5, 0),
        route6("fe00::/9", 4, 0),
        route6("fe80::/9", 4, 0),
        route6("fd00::/8", 4, 0),
        route6("::2/128", 1, 0),
    ];
    for leak in leaks {
        let table = [&harmless[..], std::slice::from_ref(&leak)].concat();
        let refused = Err(Error::Unsupported);
        assert_eq!(ipv6_block(true, &table, 9), refused, "{leak:?}");
        assert_eq!(ipv6_block(false, &table, 9), Ok(Ipv6Block::Blocked));
    }
}

// Security rule: a half that goes anywhere but straight onto the tunnel is
// somebody else's, in either family; a scoped or cloned one, and one to any
// other network, is not a half.
#[test]
fn somebody_elses_half_is_told_apart() {
    for text in ["::/1", "8000::/1"] {
        let mut routed = route6(text, 9, 0);
        assert!(!foreign_half(&[routed.clone()], 9), "{text}");
        assert!(foreign_half(&[routed.clone()], 8), "{text}");
        routed.router = Some(ip6("fe80::1"));
        assert!(foreign_half(&[routed], 9), "{text} through a router");
        for flag in [libc::RTF_IFSCOPE, libc::RTF_WASCLONED] {
            assert!(!foreign_half(&[route6(text, 8, flag)], 9), "{text}");
        }
    }
    let v4 = |dest: &str, router: Option<&str>| Route {
        dest: net(dest),
        index: 8,
        router: router.map(ip),
        flags: libc::RTF_UP,
    };
    for half in ["0.0.0.0/1", "128.0.0.0/1"] {
        assert!(foreign_half(&[v4(half, None)], 9));
        assert!(!foreign_half(&[v4(half, None)], 8));
        assert!(foreign_half(&[v4(half, Some("192.0.2.1"))], 8));
    }
    let others = [v4("0.0.0.0/0", None), v4("0.0.0.0/2", None)];
    assert!(!foreign_half(&others, 9));
    assert!(!foreign_half(&[route6("::/0", 8, 0)], 9));
    let all: Vec<String> = halves().map(|half| half.to_string()).collect();
    assert_eq!(all, ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]);
}

// Security rule: an IPv6 half is removed only where it is identical and
// marked.
#[test]
fn an_ipv6_row_matches_only_its_own_route() {
    let row = Row {
        dest: prefix("::/1"),
        luid: 9,
        next_hop: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        interface: "utun5".to_string(),
    };
    let one = |route: Route6| present(&[route], &row);
    let identical = |ours| Present::Identical { ours };
    assert_eq!(one(route6("::/1", 9, OURS)), identical(true));
    assert_eq!(one(route6("::/1", 9, 0)), identical(false));
    assert_eq!(one(route6("::/1", 4, OURS)), Present::Elsewhere);
    let mut routed = route6("::/1", 9, OURS);
    routed.router = Some(ip6("fe80::1"));
    assert_eq!(one(routed), Present::Elsewhere);
    for other in [
        route6("8000::/1", 9, OURS),
        route6("::/0", 9, OURS),
        route6("::/1", 9, OURS | libc::RTF_IFSCOPE),
    ] {
        assert_eq!(one(other), Present::None);
    }
}

// The read-only checks need no rights, and a device that does not exist
// takes no halves.
#[test]
fn the_platform_refuses_a_missing_tunnel() {
    let modes = [
        Mode::Installed,
        #[cfg(feature = "dev-mode")]
        Mode::Dev,
    ];
    for mode in modes {
        let routes = Platform::native(mode).expect("a platform").routes;
        let missing = Error::NotFound;
        assert_eq!(routes.add_full_tunnel("utun999"), Err(missing.clone()));
        assert_eq!(routes.full_tunnel_ipv6("utun999"), Err(missing.clone()));
        assert_eq!(routes.foreign_full_tunnel("utun999"), Err(missing));
        let v6 = ip6("2001:db8::1");
        assert_eq!(routes.uses_interface_v6(v6, "utun999"), Verified::No);
    }
}

// ---------------------------------------------------------------------------
// The real tables: these need root.

fn as_root(test: &str, ran: &str, body: impl FnOnce()) {
    alone_as_root_in(module_path!(), test, ran, body);
}

/// A configured device, and routes with a journal of their own.
fn tunnel(dir: &Path, last: u8) -> (Utun, MacRoutes) {
    let device = utun();
    let routes = MacRoutes::unchecked(dir);
    routes
        .configure_tunnel(&device.name, Ipv4Addr::new(198, 18, 0, last), 1300)
        .expect("configure");
    (device, routes)
}

/// Another network's device, up, with an address of each family, which a
/// route through it needs. The IPv6 one is link-local, so it is no way out.
pub(super) fn another(last: u8) -> Utun {
    let device = utun();
    Outsider.add_address(&device.name, Ipv4Addr::new(198, 18, 0, last));
    Outsider.add_address_v6(&device.name, ip6("fe80::2"));
    route_socket::set_up(&device.name, true).expect("bring the device up");
    device
}

/// The halves in the kernel's tables now, as (half, interface index,
/// marked).
fn halves_there() -> Vec<(String, u16, bool)> {
    let v4 = route_socket::table().expect("the IPv4 table");
    let v6 = route_socket::table6().expect("the IPv6 table");
    let v4 = v4.iter().filter(|r| counts(r));
    let v6 = v6.iter().filter(|r| counts(r));
    v4.map(|r| (Prefix::from(r.dest), r.index, r.flags))
        .chain(v6.map(|r| (r.dest, r.index, r.flags)))
        .filter(|(dest, ..)| halves().any(|half| half == *dest))
        .map(|(dest, index, flags)| (dest.to_string(), index, flags & OURS != 0))
        .collect()
}

/// Logs the IPv6 routes that count, so a failure shows what the runner has.
fn log_ipv6() {
    let table = route_socket::table6().expect("the IPv6 table");
    for route in table.iter().filter(|r| counts(r)) {
        say(&format!("IPV6 ROUTE {route:?}"));
    }
}

// The shared rules on the device that ships: the halves take every IPv4
// address and block every IPv6 one, while the gateway, the router and the
// local network stay on the physical network; somebody else's half is not
// taken; and with no IPv6 on the tunnel, full mode is refused only where
// IPv6 could leak. Then the halves are journalled, each in a row of its own,
// and a refusal journals nothing.
#[test]
fn passes_the_shared_full_tunnel_check() {
    as_root("passes_the_shared_full_tunnel_check", "full tunnel", || {
        let dir = state_dir("full");
        let _cleanup = Cleanup(vec![dir.clone()]);
        let (device, routes) = tunnel(&dir, 30);
        let other = another(40);
        log_ipv6();
        // macOS turns IPv6 off only on a device that had some: it gets an
        // address, which configuring it takes off again.
        Outsider.add_address_v6(&device.name, ip6("2001:db8:7::5"));
        routes
            .configure_tunnel(&device.name, ip("198.18.0.30"), 1300)
            .expect("configure again");
        let restarted = || Box::new(MacRoutes::unchecked(&dir)) as Box<dyn Routes>;
        suite::check_full_tunnel(&routes, &restarted, &Outsider, &device.name, &other.name);
        assert_eq!(journal_rows(&dir), []);

        say("STEP: refused, with nothing journalled");
        let leak = ip6("2001:db8:1::");
        Outsider.bind_ipv6(&device.name, false);
        Outsider.add_route_v6(&other.name, leak, 48);
        let refused = routes.add_full_tunnel(&device.name);
        let written = journal_rows(&dir);
        Outsider.remove_route_v6(&other.name, leak, 48);
        Outsider.bind_ipv6(&device.name, true);
        assert_eq!(refused, Err(Error::Unsupported));
        assert_eq!(written, []);

        say("STEP: the journal and the mark");
        let added = routes.add_full_tunnel(&device.name);
        let (rows, there) = (journal_rows(&dir), halves_there());
        let removed = routes.remove_full_tunnel(&device.name);
        let left = halves_there();
        assert_eq!(added, Ok(Ipv6Block::Blocked));
        assert_eq!(removed, Ok(()));
        let all = ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"];
        let dests: Vec<String> = rows.iter().map(|r| r.dest.to_string()).collect();
        assert_eq!(dests, all);
        let index = index_of(&device.name);
        assert_eq!(there, all.map(|half| (half.to_string(), index, true)));
        assert_eq!(left, []);
        assert_eq!(journal_rows(&dir), [], "rows left");

        say("STEP: only the halves go");
        let subnet = [net("198.51.100.0/24")];
        routes
            .add_tunnel_routes(&device.name, &subnet)
            .expect("a tunnel route");
        let before = journal_rows(&dir);
        let added = routes.add_full_tunnel(&device.name);
        let removed = routes.remove_full_tunnel(&device.name);
        let after = journal_rows(&dir);
        routes
            .remove_tunnel_routes(&device.name, &subnet)
            .expect("remove the tunnel route");
        assert_eq!((added, removed), (Ok(Ipv6Block::Blocked), Ok(())));
        assert_eq!(before.len(), 1, "the tunnel route");
        assert_eq!(after, before, "the tunnel route went too");

        say("STEP: an IPv6 table that cannot be read");
        let added = routes.add_full_tunnel(&device.name);
        TABLE6_FAILS.with(|fails| fails.set(true));
        let failed = routes.remove_full_tunnel(&device.name);
        TABLE6_FAILS.with(|fails| fails.set(false));
        let (kept, there) = (journal_rows(&dir), halves_there());
        let removed = routes.remove_full_tunnel(&device.name);
        assert_eq!(added, Ok(Ipv6Block::Blocked));
        assert!(
            matches!(failed, Err(Error::Failed(_))),
            "the unread table was not said: {failed:?}"
        );
        let dests: Vec<String> = kept.iter().map(|r| r.dest.to_string()).collect();
        assert_eq!(dests, ["::/1", "8000::/1"], "the IPv6 rows were not kept");
        let v6 = ["::/1", "8000::/1"].map(|half| (half.to_string(), index, true));
        assert_eq!(there, v6, "only the IPv4 halves go");
        assert_eq!(removed, Ok(()));
        assert_eq!(journal_rows(&dir), [], "rows left after the table is read");
        assert_eq!(halves_there(), []);
    });
}

// A packet size smaller than IPv6 allows does not stop the halves.
#[test]
fn a_small_packet_size_still_blocks_ipv6() {
    as_root(
        "a_small_packet_size_still_blocks_ipv6",
        "full tunnel small packets",
        || {
            let dir = state_dir("full-small");
            let _cleanup = Cleanup(vec![dir.clone()]);
            // IPv6 is not turned off on a device nothing has set up yet, nor
            // on one that has been.
            let new = route_socket::ipv6_off(&utun().name);
            let (device, routes) = tunnel(&dir, 34);
            let set_up = route_socket::ipv6_off(&device.name);
            say(&format!("IPV6 OFF: new {new:?}, set up {set_up:?}"));
            assert_eq!((new, set_up), (Ok(false), Ok(false)));
            for mtu in [576, 1279, 1280] {
                routes
                    .configure_tunnel(&device.name, ip("198.18.0.34"), mtu)
                    .expect("configure");
                let added = routes.add_full_tunnel(&device.name);
                let there = halves_there().len();
                let removed = routes.remove_full_tunnel(&device.name);
                say(&format!("MTU {mtu}: {added:?}, {there}"));
                let now = find(&device.name).expect("the device");
                assert_eq!(added, Ok(Ipv6Block::Blocked), "{mtu}");
                assert_eq!((removed, there), (Ok(()), 4), "{mtu}");
                assert_eq!(now.mtu, u32::from(mtu));
                assert_eq!(now.v6_addresses(), Vec::<Ipv6Addr>::new());
            }
        },
    );
}
