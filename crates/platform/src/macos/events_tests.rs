//! Tests of network change notifications on macOS.
//!
//! The comparison and the worker are tested here on made-up lists. The rest
//! runs on the real kernel, as root, in a process of its own like the
//! routing tests (see `routes_tests.rs`): `utun` devices the test opens play
//! the physical network, another network and the tunnel, so nothing on the
//! runner's own network changes. CI requires their names, in
//! `.github/ran/platform-unix/macos/events.txt`.

use std::cell::RefCell;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::events::{
    self, AFTER_LISTENING, Listener, MacEvents, Physical, SETTLE, Source, State, Wake,
    differs_from_capture, state, watch,
};
use super::full_tunnel_tests::another;
use super::route_socket::{self, Interface, Route, Route6, V4Address};
use super::routes::{MacRoutes, OURS};
use super::routes_tests::{
    Cleanup, Outsider, UP, Utun, alone_as_root_in, find, interface, ip, net, state_dir, utun,
};
use crate::journal::Prefix;
use crate::suite::{self, Foreign};
use crate::{
    Error, Mode, NetworkEvent, NetworkEvents, PhysicalNetwork, Platform, Result, Routes,
    Subscription,
};

const PHYSICAL: NetworkEvent = NetworkEvent::PhysicalChanged;
const IPV6: NetworkEvent = NetworkEvent::Ipv6Changed;

/// The interfaces of the made-up lists: the watched one, another and the
/// tunnel.
const WIRE: u16 = 4;
const OTHER: u16 = 5;
const TUNNEL: u16 = 9;

/// What the kernel lists.
#[derive(Clone)]
struct Lists {
    interfaces: Vec<Interface>,
    table: Vec<Route>,
    table6: Vec<Route6>,
}

fn v4(addr: &str) -> V4Address {
    V4Address {
        addr: ip(addr),
        prefix_len: 24,
        peer: None,
    }
}

fn v6(addr: &str) -> libc::sockaddr_in6 {
    // SAFETY: plain data, for which all zeroes is valid.
    let mut address: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    let addr: Ipv6Addr = addr.parse().expect("an address");
    address.sin6_addr.s6_addr = addr.octets();
    address
}

fn route(dest: &str, index: u16, router: Option<&str>, flags: libc::c_int) -> Route {
    Route {
        dest: net(dest),
        index,
        router: router.map(ip),
        flags: libc::RTF_UP | flags,
    }
}

fn route6(dest: &str, index: u16, flags: libc::c_int) -> Route6 {
    Route {
        dest: dest.parse::<Prefix>().expect("a prefix"),
        index,
        router: None,
        flags: libc::RTF_UP | flags,
    }
}

/// A network as a machine on one has it.
fn usual() -> Lists {
    let mut interfaces = vec![
        interface("en0", WIRE, UP),
        interface("en1", OTHER, UP),
        interface("utun5", TUNNEL, UP),
    ];
    interfaces[0].v4 = vec![v4("192.0.2.10")];
    interfaces[0].v6 = vec![v6("fe80::10")];
    Lists {
        interfaces,
        table: vec![
            route("0.0.0.0/0", WIRE, Some("192.0.2.1"), libc::RTF_GATEWAY),
            route("192.0.2.0/24", WIRE, None, 0),
        ],
        table6: vec![
            route6("fe80::/64", WIRE, 0),
            route6("ff00::/8", WIRE, 0),
            route6("::/0", OTHER, libc::RTF_IFSCOPE),
        ],
    }
}

fn state_of(lists: &Lists) -> State {
    state("en0", &lists.interfaces, &lists.table, &lists.table6)
}

/// Wakes in the order given, then stops.
struct Script(Vec<io::Result<Wake>>);

impl Source for Script {
    fn wait(&mut self, _: Option<Duration>) -> io::Result<Wake> {
        match self.0.is_empty() {
            true => Ok(Wake::Stop),
            false => self.0.remove(0),
        }
    }
}

/// What the worker sends for one wake per look in `looks`, starting from
/// the usual network, with this settle.
fn sends_after(settle: Duration, looks: Vec<Result<State>>) -> Vec<NetworkEvent> {
    let wakes = looks.iter().map(|_| Ok(Wake::Look)).collect();
    let looks = RefCell::new(looks);
    let look = || looks.borrow_mut().remove(0);
    let (sender, receiver) = mpsc::channel();
    let start = state_of(&usual());
    watch(&mut Script(wakes), &look, start, settle, &sender);
    drop(sender);
    receiver.into_iter().collect()
}

/// The events for the usual network becoming what `change` makes of it,
/// with no settle.
fn events_for(change: impl FnOnce(&mut Lists)) -> Vec<NetworkEvent> {
    let mut lists = usual();
    change(&mut lists);
    sends_after(Duration::ZERO, vec![Ok(state_of(&lists))])
}

// Contract: "physical changed" is sent for the watched interface alone, and
// never for a route this product added, nor for anything on the tunnel.
#[test]
fn only_the_watched_interface_is_a_physical_change() {
    assert_eq!(events_for(|_| {}), [], "nothing changed");
    // What a connection does: the gateway's route, the tunnel's routes and
    // address, and full mode's halves.
    let ours = events_for(|l| {
        let gateway = libc::RTF_GATEWAY | OURS;
        l.table
            .push(route("198.51.100.1/32", WIRE, Some("192.0.2.1"), gateway));
        l.table.push(route("0.0.0.0/1", TUNNEL, None, OURS));
        l.table6.push(route6("::/1", TUNNEL, OURS));
        l.table6.push(route6("8000::/1", TUNNEL, OURS));
        l.interfaces[2].v4 = vec![v4("198.18.0.2")];
        l.interfaces[2].flags = 0;
    });
    assert_eq!(ours, [], "our own routes, or the tunnel");
    let our_default = events_for(|l| {
        l.table
            .push(route("0.0.0.0/0", WIRE, Some("192.0.2.9"), OURS))
    });
    assert_eq!(our_default, [], "a default route of ours");
    let theirs = events_for(|l| {
        l.table.push(route("203.0.113.0/24", WIRE, None, 0));
        let cloned = libc::RTF_WASCLONED;
        l.table
            .push(route("0.0.0.0/0", WIRE, Some("192.0.2.8"), cloned));
        l.interfaces[1].v4 = vec![v4("203.0.113.21")];
        l.table
            .push(route("0.0.0.0/0", OTHER, Some("203.0.113.1"), 0));
    });
    assert_eq!(theirs, [], "an unrelated route, a clone, another network");
    // Another network becomes the first choice: this one's default route is
    // now scoped, and its router the same.
    let second = events_for(|l| l.table[0].flags |= libc::RTF_IFSCOPE);
    assert_eq!(second, [], "the default route became scoped");

    type Change = fn(&mut Lists);
    let changes: [(&str, Change); 9] = [
        ("a new address", |l| {
            l.interfaces[0].v4.push(v4("203.0.113.11"))
        }),
        // The same address on a wider network: which addresses are direct
        // changed.
        ("a wider network", |l| l.interfaces[0].v4[0].prefix_len = 20),
        ("an address gone", |l| l.interfaces[0].v4.clear()),
        ("another router", |l| {
            l.table[0].router = Some(ip("192.0.2.254"))
        }),
        ("one more router", |l| {
            let more = route("0.0.0.0/0", WIRE, Some("192.0.2.2"), libc::RTF_IFSCOPE);
            l.table.push(more);
        }),
        ("no router", |l| l.table.clear()),
        ("down", |l| l.interfaces[0].flags = 0),
        ("gone", |l| drop(l.interfaces.remove(0))),
        ("replaced", |l| {
            l.interfaces[0].index = 12;
            l.table[0].index = 12;
        }),
    ];
    for (what, change) in changes {
        assert_eq!(events_for(change), [PHYSICAL], "{what}");
    }
}

// Security rule: an IPv6 route or address that comes or goes on any
// interface is reported, so that full mode decides again whether IPv6 can
// leak. Those that carry nothing off the machine, scoped and cloned ones,
// and ours, are left out.
#[test]
fn an_ipv6_change_anywhere_is_reported() {
    for index in [WIRE, OTHER] {
        let added = events_for(|l| l.table6.push(route6("2001:db8:2::/48", index, 0)));
        assert_eq!(added, [IPV6], "a route on {index}");
        let default = events_for(|l| l.table6.push(route6("::/0", index, 0)));
        assert_eq!(default, [IPV6], "a default route on {index}");
        let address = events_for(|l| {
            let on = l.interfaces.iter_mut().find(|i| i.index == index);
            on.expect("there").v6.push(v6("2001:db8:3::10"));
        });
        assert_eq!(address, [IPV6], "an address on {index}");
    }
    // Gone again, and to another router.
    let mut with = usual();
    with.table6.push(route6("2001:db8:2::/48", OTHER, 0));
    let mut moved = with.clone();
    moved.table6[3].router = Some("fe80::9".parse().expect("an address"));
    let looks = [&with, &moved, &usual()].map(|lists| Ok(state_of(lists)));
    let sent = sends_after(Duration::ZERO, looks.into());
    assert_eq!(sent, [IPV6; 3], "a route came, moved and went");

    let left_out = events_for(|l| {
        l.table6.push(route6("fe80::/64", OTHER, 0));
        l.table6.push(route6("ff02::/32", OTHER, 0));
        l.table6.push(route6("::1/128", OTHER, 0));
        l.table6
            .push(route6("2001:db8:4::/48", OTHER, libc::RTF_IFSCOPE));
        l.table6
            .push(route6("2001:db8:6::1/128", OTHER, libc::RTF_WASCLONED));
        l.table6.push(route6("2001:db8:5::/48", OTHER, OURS));
        l.interfaces[1].v6 = vec![v6("fe80::3"), v6("::1")];
    });
    assert_eq!(left_out, []);
}

// The system takes a network's routes out and puts them back when the order
// of the networks changes. Only what stays lost is reported; anything new is
// at once; IPv6 changes are never held back.
#[test]
fn what_is_lost_for_a_moment_is_not_reported() {
    let of = |change: fn(&mut Lists)| {
        let mut lists = usual();
        change(&mut lists);
        Ok(state_of(&lists))
    };
    let long = Duration::from_secs(3600);
    let same = || of(|_| {});
    let lost: [fn(&mut Lists); 3] = [
        |l| l.table.clear(),
        |l| l.interfaces[0].flags = 0,
        |l| l.interfaces[0].v4.clear(),
    ];
    for lost in lost {
        assert_eq!(sends_after(long, vec![of(lost), same()]), [], "back");
        assert_eq!(sends_after(long, vec![of(lost)]), [], "held");
        let stayed = sends_after(Duration::ZERO, vec![of(lost), of(lost)]);
        assert_eq!(stayed, [PHYSICAL], "stayed lost");
    }
    let new: [fn(&mut Lists); 5] = [
        |l| l.table[0].router = Some(ip("192.0.2.254")),
        |l| l.interfaces[0].v4 = vec![v4("203.0.113.11")],
        |l| drop(l.interfaces.remove(0)),
        |l| l.interfaces[0].index = 12,
        |l| l.interfaces[0].v4[0].prefix_len = 20,
    ];
    for new in new {
        assert_eq!(sends_after(long, vec![of(new)]), [PHYSICAL], "at once");
        let after_lost = vec![of(|l| l.table.clear()), of(new)];
        assert_eq!(sends_after(long, after_lost), [PHYSICAL], "while held");
    }
    let both = vec![of(|l| {
        l.table.clear();
        l.table6.push(route6("2001:db8:2::/48", OTHER, 0));
    })];
    assert_eq!(sends_after(long, both), [IPV6], "IPv6 while held");
}

// A look that fails, or a socket that does, is reported the safe way; the
// socket's error also ends the events.
#[test]
fn a_failure_is_reported_as_both_changes() {
    let same = || Ok(state_of(&usual()));
    let failed = vec![Err(Error::PermissionDenied), same()];
    assert_eq!(sends_after(Duration::ZERO, failed), [PHYSICAL, IPV6]);
    let (sender, receiver) = mpsc::channel();
    let broken = io::Error::from_raw_os_error(libc::EIO);
    let mut script = Script(vec![Err(broken), Ok(Wake::Look)]);
    let look = || -> Result<State> { panic!("looked after the socket failed") };
    let start = state_of(&usual());
    watch(&mut script, &look, start, Duration::ZERO, &sender);
    drop(sender);
    assert_eq!(receiver.into_iter().collect::<Vec<_>>(), [PHYSICAL, IPV6]);
}

// A change between capturing the network and subscribing to it is reported,
// not taken as the starting point.
#[test]
fn a_change_since_capture_is_noticed() {
    let captured = PhysicalNetwork {
        interface: "en0".to_string(),
        next_hop: Some(ip("192.0.2.1")),
        own_addresses: vec![ip("192.0.2.10"), ip("203.0.113.9")],
        on_link: Vec::new(),
        dns_servers: Some(Vec::new()),
    };
    let now = |change: fn(&mut Lists)| -> Physical {
        let mut lists = usual();
        change(&mut lists);
        state_of(&lists).physical
    };
    assert!(!differs_from_capture(&now(|_| {}), &captured));
    let changed: [fn(&mut Lists); 4] = [
        |l| l.interfaces[0].flags = 0,
        |l| drop(l.interfaces.remove(0)),
        |l| l.interfaces[0].v4.push(v4("198.51.100.5")),
        |l| l.table[0].router = Some(ip("192.0.2.254")),
    ];
    for change in changed {
        let now = now(change);
        assert!(differs_from_capture(&now, &captured), "{now:?}");
    }
}

// Full mode is refused until all of it is written, even though IPv6 changes
// are sent.
#[test]
fn full_mode_stays_refused() {
    let modes = [
        Mode::Installed,
        #[cfg(feature = "dev-mode")]
        Mode::Dev,
    ];
    for mode in modes {
        let events = Platform::native(mode).expect("a platform").events;
        assert!(!events.reports_ipv6_changes());
    }
}

// ---------------------------------------------------------------------------
// The real kernel: these need root.

fn as_root(test: &str, ran: &str, body: impl FnOnce()) {
    alone_as_root_in(module_path!(), test, ran, body);
}

/// A device playing a network, up, with `own` as its address.
fn network(own: Ipv4Addr) -> (Utun, PhysicalNetwork) {
    let device = utun();
    Outsider.add_address(&device.name, own);
    route_socket::set_up(&device.name, true).expect("bring the device up");
    let physical = PhysicalNetwork {
        interface: device.name.clone(),
        next_hop: None,
        own_addresses: vec![own],
        on_link: Vec::new(),
        dns_servers: Some(Vec::new()),
    };
    (device, physical)
}

/// The events, saying that IPv6 changes are reported, as they are: the
/// product says so only once all of full mode exists.
struct Reporting;

impl NetworkEvents for Reporting {
    fn subscribe(&self, watching: &PhysicalNetwork) -> Result<Subscription> {
        MacEvents.subscribe(watching)
    }

    fn reports_ipv6_changes(&self) -> bool {
        true
    }
}

// The shared rules on the real kernel: "physical changed" for a new address
// on the watched network and for its link going down and up, never for the
// routes this product adds or removes, full mode's halves included, nor for
// anything on the tunnel or another interface; "IPv6 changed" for an IPv6
// route or address that comes or goes on another interface.
#[test]
fn passes_the_shared_events_check() {
    as_root("passes_the_shared_events_check", "events", || {
        let dir = state_dir("events");
        let _cleanup = Cleanup(vec![dir.clone()]);
        let routes = MacRoutes::unchecked(&dir);
        let (_wire, physical) = network(ip("198.18.0.40"));
        let other = another(46);
        let device = utun();
        std::thread::sleep(Duration::from_secs(2));
        suite::check_events(
            &Reporting,
            &routes,
            &Outsider,
            &physical,
            &device.name,
            &other.name,
        );
    });
}

// Contract: dropping a subscription ends it at once, socket and thread,
// with no change needed to wake it. A real network needs no root to watch,
// and with no change nothing is sent.
#[test]
fn a_dropped_subscription_ends_at_once() {
    as_root("a_dropped_subscription_ends_at_once", "events ends", || {
        let dir = state_dir("events-ends");
        let _cleanup = Cleanup(vec![dir.clone()]);
        let captured = MacRoutes::unchecked(&dir).capture_physical(ip("192.0.2.1"));
        let physical = captured.expect("capture");
        suite::check_subscription_ends(&MacEvents, &physical, &events::live);
        let quiet = MacEvents.subscribe(&physical).expect("subscribe");
        let event = quiet.events().recv_timeout(Duration::from_secs(1)).ok();
        assert_ne!(event, Some(PHYSICAL), "nothing changed since capture");
    });
}

// A change between capturing the network and subscribing is reported, as
// the first event.
#[test]
fn a_change_since_capture_is_reported() {
    as_root(
        "a_change_since_capture_is_reported",
        "events since capture",
        || {
            let (wire, physical) = network(ip("198.18.0.42"));
            Outsider.add_address(&wire.name, ip("198.18.0.43"));
            let events = MacEvents.subscribe(&physical).expect("subscribe");
            let first = events.events().recv_timeout(Duration::from_secs(5)).ok();
            assert_eq!(first, Some(PHYSICAL), "the change was missed");
        },
    );
}

// Security rule: listening starts before the first look, so a change between
// the two is reported, as is any later one.
#[test]
fn a_change_while_starting_is_reported() {
    as_root(
        "a_change_while_starting_is_reported",
        "events while starting",
        || {
            let (wire, physical) = network(ip("198.18.0.46"));
            let name = wire.name.clone();
            AFTER_LISTENING.with(|hook| {
                let change = move || Outsider.add_address(&name, ip("198.18.0.47"));
                *hook.borrow_mut() = Some(Box::new(change));
            });
            let events = MacEvents.subscribe(&physical).expect("subscribe");
            let ran = AFTER_LISTENING.with(|hook| hook.borrow().is_none());
            let first = events.events().recv_timeout(Duration::from_secs(5)).ok();
            assert!(ran, "the hook did not run");
            assert_eq!(first, Some(PHYSICAL), "a change while starting was missed");
        },
    );
}

// A link that goes down and comes back at once sends nothing; one that
// stays down is reported once the settle has passed.
#[test]
fn a_brief_loss_is_not_reported() {
    as_root("a_brief_loss_is_not_reported", "events flap", || {
        let (wire, physical) = network(ip("198.18.0.44"));
        let events = MacEvents.subscribe(&physical).expect("subscribe");
        let next = |wait| events.events().recv_timeout(wait).ok();
        Outsider.set_link(&wire.name, false);
        std::thread::sleep(Duration::from_millis(200));
        Outsider.set_link(&wire.name, true);
        let event = next(SETTLE + Duration::from_secs(2));
        assert_eq!(event, None, "a brief loss was reported");
        let started = Instant::now();
        Outsider.set_link(&wire.name, false);
        let event = next(SETTLE + Duration::from_secs(5));
        assert_eq!(event, Some(PHYSICAL), "a lasting loss was not reported");
        assert!(started.elapsed() >= SETTLE / 2, "before the settle");
    });
}

// Security rule: the kernel drops notices that do not fit and does not say
// so, and no change is missed all the same. With far more notices than the
// socket holds, none of them read, the wait still ends in a look, the last
// change is there to see in it, and later notices are still heard.
#[test]
fn a_flood_of_notices_hides_no_change() {
    as_root("a_flood_of_notices_hides_no_change", "events flood", || {
        let (wire, physical) = network(ip("198.18.0.45"));
        let (stop, stopped) = UnixStream::pair().expect("a pair");
        let mut listener = Listener::open(stopped).expect("listen");
        for _ in 0..1000 {
            Outsider.add_address(&wire.name, ip("198.18.0.46"));
            let removed = route_socket::remove_address(&wire.name, ip("198.18.0.46"));
            removed.expect("remove the address");
        }
        // Whatever there is room for has come; this has room no more.
        Outsider.add_address(&wire.name, ip("198.18.0.47"));
        let mut waits = 0;
        let long = Some(Duration::from_secs(1));
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(1) {
            assert_eq!(listener.wait(long).expect("wait"), Wake::Look);
            waits += 1;
        }
        assert!(waits <= 16, "the notices were not read: {waits} waits");
        let now = find(&physical.interface).expect("the device");
        let last = now.v4.iter().any(|a| a.addr == ip("198.18.0.47"));
        assert!(last, "the last change");
        Outsider.add_address(&wire.name, ip("198.18.0.48"));
        let started = Instant::now();
        let heard = listener.wait(Some(Duration::from_secs(20)));
        assert_eq!(heard.expect("wait"), Wake::Look);
        assert!(started.elapsed() < Duration::from_secs(10), "unheard");
        drop(stop);
        assert_eq!(listener.wait(None).expect("wait"), Wake::Stop);
    });
}
