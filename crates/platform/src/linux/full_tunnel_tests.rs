//! Tests of full mode's routes on Linux. Those of its DNS are in
//! `dns_tests.rs`.
//!
//! Those that change routes need root and a network namespace of their own,
//! made by [`namespace`], so that the runner keeps its own connections. They
//! run as the routing tests do (see `routes_tests.rs`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};

use super::full_tunnel::{default_on_a_tunnel, foreign_halves, leaks, verdict_v6};
use super::netlink::{
    self, AF_INET, AF_INET6, AF_UNSPEC, IFF_RUNNING, IFF_UP, Link, RT_TABLE_DEFAULT,
    RT_TABLE_LOCAL, RT_TABLE_MAIN, RTM_F_CLONED, RTN_UNICAST, RTN_UNREACHABLE, RTNH_F_LINKDOWN,
    Route, Rule,
};
use super::routes::{LinuxRoutes, is_ours};
use super::routes_tests::{Outsider, Tun, as_root_in, ip_ok, say};
use crate::suite::{self, Foreign};
use crate::{Error, Ipv6Block, LINUX_ROUTE_PROTOCOL, Routes, Verified};

// Reading the table needs no rights, and nothing here writes anything.
#[test]
fn full_mode_says_no_such_device() {
    let gone = Some(Error::NotFound);
    assert_eq!(LinuxRoutes.add_full_tunnel("uvt-none0").err(), gone);
    assert_eq!(LinuxRoutes.full_tunnel_ipv6("uvt-none0").err(), gone);
    assert!(LinuxRoutes.foreign_full_tunnel("uvt-none0").is_ok());
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let used = LinuxRoutes.uses_interface_v6(v6, "uvt-none0");
    assert_eq!(used, Verified::No);
}

/// What stands for the physical network in a test's own namespace.
pub(super) const WIRE: &str = "uvt-wire0";
/// The machine's IPv6 address there.
const WIRE_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 9, 0, 0, 0, 0, 2);

/// Puts this thread, and what it starts, in a network namespace of its own
/// with one network, which has a router. It goes with the process.
pub(super) fn namespace() -> Tun {
    // SAFETY: the call takes no pointers and changes only this thread's
    // namespace.
    let status = unsafe { libc::unshare(libc::CLONE_NEWNET) };
    assert_eq!(status, 0, "unshare: {}", io::Error::last_os_error());
    ip_ok(&["link", "set", "dev", "lo", "up"]);
    // Ethernet, as a real one is: a tunnel with a default route is refused.
    let wire = Tun::open_ethernet(WIRE);
    ip_ok(&["addr", "add", "203.0.113.2/24", "dev", WIRE]);
    ip_ok(&["link", "set", "dev", WIRE, "up"]);
    ip_ok(&["route", "add", "default", "via", "203.0.113.1"]);
    wire
}

/// Gives the wire an IPv6 network, and a default route through it.
pub(super) fn give_ipv6() {
    Outsider.add_address_v6(WIRE, WIRE_V6);
    ip_ok(&["-6", "route", "add", "default", "dev", WIRE]);
}

pub(super) fn tunnel(name: &str, last: u8) -> Tun {
    let tun = Tun::open(name);
    LinuxRoutes
        .configure_tunnel(name, Ipv4Addr::new(198, 18, 0, last), 1400)
        .expect("configure");
    tun
}

fn as_root(name: &str, test: &str, body: impl FnOnce()) {
    as_root_in(module_path!(), name, test, body);
}

fn marked() -> Vec<Route> {
    let table = netlink::routes(AF_UNSPEC).expect("the routing table");
    table.into_iter().filter(is_ours).collect()
}

fn v6(text: &str) -> Ipv6Addr {
    text.parse().expect("an address")
}

// The shared rules: the halves take every IPv4 address and block every IPv6
// one, while the gateway, the router and the local network stay on the
// physical network; somebody else's half is not taken; and with no IPv6 on
// the tunnel, full mode is refused only where IPv6 could leak.
#[test]
fn passes_the_shared_full_tunnel_check() {
    let test = "passes_the_shared_full_tunnel_check";
    as_root("full tunnel", test, || {
        let _wire = namespace();
        let (tun, other) = (tunnel("uvt-full0", 2), tunnel("uvt-other0", 3));
        let restarted = || Box::new(LinuxRoutes) as Box<dyn Routes>;
        suite::check_full_tunnel(&LinuxRoutes, &restarted, &Outsider, &tun.name, &other.name);
        assert_eq!(marked(), []);
    });
}

/// Whether a packet to `dest` comes out of `tun` within a moment.
fn arrives(tun: &Tun, dest: impl Into<IpAddr>) -> bool {
    let dest = dest.into();
    let until = Instant::now() + Duration::from_secs(1);
    loop {
        let left = until.saturating_duration_since(Instant::now());
        let wait = Timespec::try_from(left).expect("fits");
        let mut ready = [PollFd::new(&tun.fd, PollFlags::IN)];
        if poll(&mut ready, Some(&wait)).expect("poll") == 0 {
            return false;
        }
        let mut packet = [0u8; 2048];
        let read = rustix::io::read(&tun.fd, &mut packet[..]).expect("read");
        // The wire is Ethernet: its frames start with a 14-byte header.
        let header = if tun.ethernet { 14 } else { 0 };
        let (packet, read) = (&packet[header..], read.saturating_sub(header));
        let to = match (packet[0] >> 4, dest) {
            (4, IpAddr::V4(v4)) if read >= 20 => packet[16..20] == v4.octets(),
            (6, IpAddr::V6(v6)) if read >= 40 => packet[24..40] == v6.octets(),
            _ => false,
        };
        if to {
            return true;
        }
    }
}

// Security rule: IPv6 is blocked, at once, on a machine with IPv6 of its
// own. The kernel would send from the wire's address into the tunnel, so
// the refusal is the block's doing: a connection fails with "no route to
// host" and nothing leaves by the wire or into the tunnel. With the block
// taken away by somebody else the half still keeps it off the wire. The
// local network's own IPv6 stays direct throughout.
#[test]
fn ipv6_fails_at_once_on_a_machine_that_has_it() {
    let test = "ipv6_fails_at_once_on_a_machine_that_has_it";
    as_root("full tunnel ipv6", test, || {
        let wire = namespace();
        give_ipv6();
        let tun = tunnel("uvt-six0", 4);
        let (far, near) = (v6("2001:db8:ffff::1"), v6("2001:db8:9::5"));
        let send = |dest: Ipv6Addr| {
            let socket = UdpSocket::bind("[::]:0").expect("a socket");
            socket.send_to(b"probe", (dest, 9)).map(drop)
        };
        let uses = |dest, name: &str| LinuxRoutes.uses_interface_v6(dest, name);
        send(far).expect("IPv6 before full mode");
        assert!(arrives(&wire, far), "no IPv6 to begin with");
        assert_eq!(uses(far, WIRE), Verified::Yes);

        let added = LinuxRoutes.add_full_tunnel(&tun.name);
        assert_eq!(added, Ok(Ipv6Block::Blocked));
        let started = Instant::now();
        let refused = TcpStream::connect((far, 9)).expect_err("a connection");
        assert!(started.elapsed() < Duration::from_secs(1), "not at once");
        assert_eq!(refused.raw_os_error(), Some(libc::EHOSTUNREACH));
        assert!(send(far).is_err(), "a packet was taken");
        assert!(!arrives(&wire, far), "a packet left by the wire");
        assert!(!arrives(&tun, far), "a packet went into the tunnel");
        assert_eq!(uses(far, &tun.name), Verified::Yes, "blocked");
        assert_eq!(uses(far, WIRE), Verified::No);
        send(near).expect("the local network");
        assert!(arrives(&wire, near), "the local network is not direct");
        assert_eq!(uses(near, WIRE), Verified::Yes);

        // The halves behind the blocks.
        for half in ["::/1", "8000::/1"] {
            ip_ok(&["-6", "route", "del", "unreachable", half, "metric", "1"]);
        }
        send(far).expect("the half takes it");
        assert!(arrives(&tun, far), "the half did not take it");
        assert!(!arrives(&wire, far), "a packet left by the wire");
        assert_eq!(uses(far, &tun.name), Verified::Yes, "by the half");

        // With the tunnel's link gone nothing is the tunnel's.
        LinuxRoutes.add_full_tunnel(&tun.name).expect("block again");
        tun.set_carrier(false);
        // The kernel notices a moment later.
        let until = Instant::now() + Duration::from_secs(5);
        while uses(far, &tun.name) != Verified::No && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(uses(far, &tun.name), Verified::No, "a dead tunnel");
        tun.set_carrier(true);

        LinuxRoutes.remove_full_tunnel(&tun.name).expect("remove");
        assert_eq!(marked(), []);
        send(far).expect("IPv6 after full mode");
        assert!(arrives(&wire, far), "IPv6 did not come back");
        assert_eq!(uses(far, &tun.name), Verified::No);
    });
}

/// How a program ties its packets to an interface.
#[derive(Debug, Clone, Copy)]
enum Tied {
    /// Not at all.
    No,
    /// `SO_BINDTODEVICE`.
    Device,
    /// `IP_UNICAST_IF` or `IPV6_UNICAST_IF`.
    Unicast,
    /// By the source address, which is the interface's.
    Address,
}

/// A socket tied to the wire.
fn tied_to_wire(how: Tied, v6: bool) -> UdpSocket {
    let any = if v6 { "[::]:0" } else { "0.0.0.0:0" };
    let own = if v6 {
        SocketAddr::new(WIRE_V6.into(), 0)
    } else {
        SocketAddr::from(([203, 0, 113, 2], 0))
    };
    let socket = match how {
        Tied::Address => UdpSocket::bind(own),
        _ => UdpSocket::bind(any),
    };
    let socket = socket.expect("a socket");
    let links = netlink::links().expect("the links");
    let wire = links.iter().find(|link| link.name == WIRE);
    let index = wire.expect("the wire").index.to_be_bytes();
    let (level, option, value) = match (how, v6) {
        (Tied::No | Tied::Address, _) => return socket,
        (Tied::Device, _) => (libc::SOL_SOCKET, libc::SO_BINDTODEVICE, WIRE.as_bytes()),
        (Tied::Unicast, false) => (libc::IPPROTO_IP, libc::IP_UNICAST_IF, &index[..]),
        (Tied::Unicast, true) => (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_IF, &index[..]),
    };
    let len = libc::socklen_t::try_from(value.len()).expect("short");
    // SAFETY: `value` is live and of the length given, and the descriptor is
    // open.
    let status = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            value.as_ptr().cast(),
            len,
        )
    };
    assert_eq!(status, 0, "{how:?}: {}", io::Error::last_os_error());
    socket
}

// A measurement, not a rule: where the packets of a program that ties itself
// to the physical network go in full mode, said in the log. Only an untied
// program's are checked.
#[test]
fn where_a_tied_programs_packets_go_is_measured() {
    let test = "where_a_tied_programs_packets_go_is_measured";
    as_root("full tunnel tied", test, || {
        let wire = namespace();
        give_ipv6();
        let tun = tunnel("uvt-tied0", 8);
        let far: [IpAddr; 2] = [
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
            v6("2001:db8:ffff::9").into(),
        ];
        let measure = |how: Tied, dest: IpAddr| {
            let sent = tied_to_wire(how, dest.is_ipv6()).send_to(b"probe", (dest, 9));
            let [wire, tunnel] = [&wire, &tun].map(|device| arrives(device, dest));
            let error = sent.err().and_then(|error| error.raw_os_error());
            (wire, tunnel, error)
        };
        // Each way of sending is seen to leave before full mode, so one that
        // sends nowhere cannot pass for blocked.
        for how in [Tied::No, Tied::Device, Tied::Unicast, Tied::Address] {
            for dest in far {
                let found = measure(how, dest);
                assert_eq!(
                    found,
                    (true, false, None),
                    "{how:?} {dest} before full mode"
                );
            }
        }
        LinuxRoutes.add_full_tunnel(&tun.name).expect("full mode");
        for how in [Tied::No, Tied::Device, Tied::Unicast, Tied::Address] {
            for dest in far {
                let (by_wire, by_tunnel, error) = measure(how, dest);
                say(&format!(
                    "MEASURED TIED {how:?} {dest}: wire {by_wire}, tunnel {by_tunnel}, error {error:?}"
                ));
                if matches!(how, Tied::No) {
                    assert!(!by_wire, "{dest}: an untied program's packet left");
                    assert_eq!(by_tunnel, dest.is_ipv4(), "{dest}");
                }
            }
        }
        LinuxRoutes.remove_full_tunnel(&tun.name).expect("remove");
    });
}

// What blocks IPv6 is on no interface, so it outlives a tunnel device that
// went with a killed service. Removing full mode, and start-up's removal of
// everything, both find it with the device gone, and take nobody else's.
#[test]
fn the_ipv6_block_is_removed_with_the_tunnel_gone() {
    let test = "the_ipv6_block_is_removed_with_the_tunnel_gone";
    as_root("full tunnel crash", test, || {
        let _wire = namespace();
        let name = "uvt-gone0";
        for start_up in [false, true] {
            let tun = tunnel(name, 5);
            LinuxRoutes.add_full_tunnel(name).expect("add");
            assert_eq!(marked().len(), 6, "four halves and two blocks");
            drop(tun);
            let left = marked();
            assert_eq!(left.len(), 2, "{left:?}");
            let removed = match start_up {
                true => LinuxRoutes.remove_all(),
                false => LinuxRoutes.remove_full_tunnel(name),
            };
            assert_eq!(removed, Ok(()));
            assert_eq!(marked(), []);
        }
        // Somebody else's refusal of all IPv6 is seen, and stays.
        let _tun = tunnel(name, 5);
        ip_ok(&["-6", "route", "add", "unreachable", "::/1", "metric", "1"]);
        assert_eq!(LinuxRoutes.foreign_full_tunnel(name), Ok(true));
        let refused = LinuxRoutes.add_full_tunnel(name);
        assert_eq!(refused, Err(Error::AlreadyExists));
        LinuxRoutes.remove_full_tunnel(name).expect("remove");
        assert_eq!(LinuxRoutes.foreign_full_tunnel(name), Ok(true), "took it");
    });
}

// Security rule: another VPN's routing rules are seen, as `wg-quick` and
// Mullvad set them, IPv4 and IPv6: a rule, for whichever packets, to a table
// that takes everything. A table no rule asks, and one that takes only some
// networks, as Tailscale's without an exit node, are not that, unless the
// route that takes everything is on another tunnel: that is foreign in any
// table, since the DNS block lets that tunnel through.
#[test]
fn another_vpns_rules_are_seen() {
    as_root("full tunnel rules", "another_vpns_rules_are_seen", || {
        let _wire = namespace();
        let (tun, other) = (tunnel("uvt-rule0", 6), tunnel("uvt-rule1", 7));
        let foreign = || LinuxRoutes.foreign_full_tunnel(&tun.name).expect("read");
        let dev = other.name.as_str();
        assert!(!foreign(), "to begin with");
        ip_ok(&["-4", "route", "add", "default", "dev", dev, "metric", "50"]);
        assert!(foreign(), "a default route on another tunnel");
        ip_ok(&["-4", "route", "del", "default", "dev", dev, "metric", "50"]);
        assert!(!foreign(), "and gone again");
        for (family, some) in [("-4", "198.51.100.0/24"), ("-6", "2001:db8:7::/48")] {
            let on = |verb, net, dev| {
                ip_ok(&[family, "route", verb, net, "dev", dev, "table", "51820"]);
            };
            on("add", "default", dev);
            assert!(
                foreign(),
                "{family}: another tunnel's, in a table no rule asks"
            );
            on("del", "default", dev);
            // The rules alone, on a device that is not a tunnel.
            let rule = |verb| ip_ok(&[family, "rule", verb, "fwmark", "51820", "table", "51820"]);
            let route = |verb, net| on(verb, net, WIRE);
            route("add", "default");
            assert!(!foreign(), "{family}: a table no rule asks");
            rule("add");
            assert!(foreign(), "{family}: a rule to a default route");
            route("del", "default");
            route("add", some);
            assert!(!foreign(), "{family}: a rule to some networks");
            rule("del");
            route("del", some);
        }
    });
}

fn route(dst: &str, len: u8, oif: u32) -> Route {
    let dst: IpAddr = dst.parse().expect("an address");
    Route {
        family: match dst {
            IpAddr::V4(_) => AF_INET,
            IpAddr::V6(_) => AF_INET6,
        },
        dst,
        dst_len: len,
        tos: 0,
        table: RT_TABLE_MAIN,
        protocol: 3,
        scope: 0,
        kind: RTN_UNICAST,
        flags: 0,
        oif: Some(oif),
        gateway: None,
        priority: Some(1024),
        multipath: false,
        via: false,
    }
}

/// One of the product's routes that block IPv6, as the kernel lists it: on
/// the loopback interface.
fn block(dst: &str) -> Route {
    Route {
        kind: RTN_UNREACHABLE,
        protocol: LINUX_ROUTE_PROTOCOL,
        priority: Some(1),
        ..route(dst, 1, 1)
    }
}

const TUNNEL: u32 = 7;
const LAN: u32 = 2;

#[test]
fn a_half_elsewhere_or_a_rules_default_route_is_foreign() {
    let rules = [(AF_INET, 100), (AF_INET6, 200)].map(|(family, table)| Rule {
        family,
        table,
        priority: 5_000,
    });
    let foreign = |route: &Route| foreign_halves(std::slice::from_ref(route), &rules, Some(TUNNEL));
    for (dst, len) in [("0.0.0.0", 1), ("128.0.0.0", 1), ("::", 1), ("8000::", 1)] {
        assert!(!foreign(&route(dst, len, TUNNEL)), "{dst}: our own");
        assert!(foreign(&route(dst, len, LAN)), "{dst}: elsewhere");
        let own = [route(dst, len, TUNNEL)];
        assert!(foreign_halves(&own, &rules, None), "{dst}: no tunnel");
        let by_router = Route {
            gateway: Some("192.0.2.9".parse().unwrap()),
            ..route(dst, len, TUNNEL)
        };
        assert!(foreign(&by_router), "{dst}: by a next hop");
        for (multipath, via) in [(true, false), (false, true)] {
            let spread = Route {
                multipath,
                via,
                ..route(dst, len, TUNNEL)
            };
            assert!(foreign(&spread), "{dst}: not only on the tunnel");
        }
    }
    // The main table's default routes are what full mode lies over.
    assert!(!foreign(&route("0.0.0.0", 0, LAN)));
    assert!(!foreign(&route("::", 0, LAN)));
    assert!(!foreign(&route("64.0.0.0", 2, LAN)));
    // What blocks IPv6 is ours only with the mark.
    assert!(!foreign(&block("::")));
    let theirs = Route {
        protocol: 3,
        ..block("::")
    };
    assert!(foreign(&theirs));
    // A table of its own counts where a rule of its family asks it.
    for len in [0, 1] {
        let in_table = |dst: &str, table| Route {
            table,
            ..route(dst, len, LAN)
        };
        assert!(foreign(&in_table("0.0.0.0", 100)));
        assert!(foreign(&in_table("::", 200)));
        assert!(!foreign(&in_table("0.0.0.0", 200)), "the other family's");
        assert!(!foreign(&in_table("::", 100)), "the other family's");
        assert!(!foreign(&in_table("::", 300)), "no rule");
        // The kernel's own tables, told by the place of the rule that asks
        // them: at their own they come after the main table, but at any other
        // they may come before it.
        let kernels = [(0, RT_TABLE_LOCAL), (32_767, RT_TABLE_DEFAULT)];
        for (priority, table) in kernels {
            let family = AF_INET6;
            let routes = [in_table("::", table)];
            let at = |priority| {
                [Rule {
                    family,
                    table,
                    priority,
                }]
            };
            assert!(
                !foreign_halves(&routes, &at(priority), Some(TUNNEL)),
                "{table}"
            );
            assert!(
                foreign_halves(&routes, &at(100), Some(TUNNEL)),
                "{table} at 100"
            );
        }
        let main_elsewhere = [Rule {
            family: AF_INET6,
            table: RT_TABLE_MAIN,
            priority: 100,
        }];
        let lan_default = [route("::", 0, LAN)];
        let quiet = foreign_halves(&lan_default, &main_elsewhere, Some(TUNNEL));
        assert!(
            !quiet,
            "the main table, asked earlier, still has the halves"
        );
    }
}

// Security rule: a default route on another VPN's tunnel is seen, in any
// table and family, and on nothing else.
#[test]
fn a_default_route_on_another_software_tunnel_is_foreign() {
    const OTHER: u32 = 9;
    let tun = |index| Link {
        hardware: netlink::ARPHRD_NONE,
        kind: Some("tun".to_string()),
        ..link(index, IFF_UP)
    };
    let links = [link(LAN, IFF_UP), tun(TUNNEL), tun(OTHER)];
    let seen = |route: Route| default_on_a_tunnel(&[route], &links, Some(TUNNEL));
    for dst in ["0.0.0.0", "::"] {
        assert!(seen(route(dst, 0, OTHER)), "{dst}");
        let table = 52;
        let other_table = Route {
            table,
            ..route(dst, 0, OTHER)
        };
        assert!(seen(other_table), "{dst} in another table");
        assert!(!seen(route(dst, 0, LAN)), "{dst} on the network");
        assert!(!seen(route(dst, 0, TUNNEL)), "{dst} on ours");
        assert!(!seen(route(dst, 8, OTHER)), "{dst}: some networks");
        let refuses = Route {
            kind: RTN_UNREACHABLE,
            ..route(dst, 0, OTHER)
        };
        assert!(!seen(refuses), "{dst}: it carries nothing");
        let several = Route {
            oif: None,
            multipath: true,
            ..route(dst, 0, LAN)
        };
        assert!(seen(several.clone()), "{dst}: next hops not said");
        let alone = default_on_a_tunnel(&[several], &links[..2], Some(TUNNEL));
        assert!(!alone, "{dst}: and no other tunnel");
    }
}

// Security rule: every IPv6 route that could carry traffic past the tunnel
// is a leak path, except within link-local, loopback and multicast.
#[test]
fn only_link_local_loopback_and_multicast_routes_cannot_leak() {
    for (dst, len) in [("fe80::", 10), ("fe80::", 64), ("ff00::", 8), ("::1", 128)] {
        assert!(!leaks(&route(dst, len, LAN), TUNNEL), "{dst}/{len}");
    }
    let wide = [("fe80::", 9), ("ff00::", 7), ("::1", 127), ("::", 0)];
    let usual = [("2001::", 32), ("2001:db8::", 64), ("fd00::1", 128)];
    for (dst, len) in wide.into_iter().chain(usual) {
        let there = route(dst, len, LAN);
        assert!(leaks(&there, TUNNEL), "{dst}/{len}");
        assert!(!leaks(&there, LAN), "{dst}/{len} on the tunnel");
        let table = 100;
        let elsewhere = Route { table, ..there };
        assert!(leaks(&elsewhere, TUNNEL), "{dst}/{len} in another table");
    }
    let global = route("2001:db8::", 64, LAN);
    let hidden = Route {
        oif: None,
        multipath: true,
        ..global.clone()
    };
    assert!(leaks(&hidden, TUNNEL), "next hops it does not say");
    let refuses = Route {
        kind: RTN_UNREACHABLE,
        ..global.clone()
    };
    assert!(!leaks(&refuses, TUNNEL), "it carries nothing");
    let flags = RTM_F_CLONED;
    let cloned = Route { flags, ..global };
    assert!(!leaks(&cloned, TUNNEL), "the kernel's own copy");
    assert!(!leaks(&route("198.51.100.0", 24, LAN), TUNNEL), "IPv4");
}

fn link(index: u32, flags: u32) -> Link {
    Link {
        index,
        name: format!("if{index}"),
        flags,
        kind: None,
        mtu: None,
        hardware: 1,
        ipv6: true,
    }
}

// Security rule: the IPv6 check fails closed. A refusal counts as the
// tunnel's only when the product's block wins and the half behind it is on
// the tunnel, which works; and routes equally good on the tunnel and
// elsewhere are `Unknown`, whichever the kernel picked.
#[test]
fn the_ipv6_check_fails_closed() {
    use Verified::{No, Unknown, Yes};
    let up = IFF_UP | IFF_RUNNING;
    let links = [link(LAN, up), link(TUNNEL, up)];
    let dest = v6("4000::1");
    let by = |oif| Ok(route("4000::1", 128, oif));
    let error = |code| Err(io::Error::from_raw_os_error(code));
    let refused = || error(libc::EHOSTUNREACH);
    let ask = |lookup, table: &[Route]| verdict_v6(lookup, dest, TUNNEL, table, &links);
    let (lan, half) = (route("::", 0, LAN), route("::", 1, TUNNEL));

    let blocked = [lan.clone(), half.clone(), block("::")];
    assert_eq!(ask(refused(), &blocked), Yes);
    assert_eq!(ask(refused(), &blocked[..2]), Unknown, "not our refusal");
    let from_lan = verdict_v6(refused(), dest, LAN, &blocked, &links);
    assert_eq!(from_lan, No, "seen from the wire");
    assert_eq!(ask(refused(), &[lan.clone(), block("::")]), No, "no half");
    let half_elsewhere = [block("::"), route("::", 1, LAN)];
    assert_eq!(ask(refused(), &half_elsewhere), No);
    let other_half = [block("::"), route("8000::", 1, TUNNEL)];
    assert_eq!(ask(refused(), &other_half), No, "the other half");
    let mut other_table = blocked.clone();
    other_table[1].table = 100;
    assert_eq!(ask(refused(), &other_table), No, "a half in another table");
    let theirs = Route {
        protocol: 3,
        ..block("::")
    };
    assert_ne!(ask(refused(), &[half.clone(), theirs]), Yes, "not ours");
    let narrower = [half.clone(), block("::"), route("4000::", 16, LAN)];
    assert_ne!(ask(refused(), &narrower), Yes, "a more specific route");
    let dead = [link(LAN, up), link(TUNNEL, IFF_UP)];
    assert_eq!(verdict_v6(refused(), dest, TUNNEL, &blocked, &dead), No);
    assert_eq!(ask(error(libc::EIO), &blocked), Unknown);
    assert_eq!(ask(error(libc::ENETUNREACH), &[]), No);
    assert_eq!(ask(refused(), &[]), No, "refused with no route of ours");

    // With no block, the half itself.
    assert_eq!(ask(by(TUNNEL), &blocked[..2]), Yes);
    assert_eq!(ask(by(LAN), &[lan]), No);
    let tie = [half.clone(), route("::", 1, LAN)];
    assert_eq!(ask(by(TUNNEL), &tie), Unknown, "a tie");
    assert_eq!(ask(by(LAN), &tie), Unknown, "a tie");
    let wide_tie = [route("::", 0, TUNNEL), route("::", 0, LAN)];
    assert_eq!(
        ask(by(TUNNEL), &wide_tie),
        Unknown,
        "a tie of default routes"
    );
    let spread = Route {
        oif: None,
        multipath: true,
        ..half.clone()
    };
    assert_eq!(ask(by(TUNNEL), &[spread]), Unknown, "several next hops");
    // Not ties: another metric, a link that does not work, another table,
    // another network, a copy the kernel made.
    let changes: [fn(&mut Route); 5] = [
        |r| r.priority = Some(2048),
        |r| r.flags = RTNH_F_LINKDOWN,
        |r| r.table = 100,
        |r| r.dst = IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)),
        |r| r.flags = RTM_F_CLONED,
    ];
    for (n, change) in changes.into_iter().enumerate() {
        let mut other = route("::", 1, LAN);
        change(&mut other);
        assert_eq!(ask(by(TUNNEL), &[half.clone(), other]), Yes, "change {n}");
    }
    let down = [link(LAN, IFF_UP), link(TUNNEL, up)];
    let answer = verdict_v6(by(TUNNEL), dest, TUNNEL, &tie, &down);
    assert_eq!(answer, Yes, "a tie with a link that does not work");
}
