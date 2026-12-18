//! Tests of full mode's catch-all DNS on macOS. They run as the split DNS
//! tests do (see `dns_tests.rs`), and CI requires their names, in
//! `.github/ran/platform-unix/macos/catch-all.txt`.
//!
//! While the catch-all is set every name the machine resolves goes to a
//! device only the test reads, so each test keeps it for as short a time as
//! it can.

use std::cell::RefCell;
use std::net::Ipv4Addr;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use super::dns::{Effective, Entry, SessionDns};
use super::dns_tests::{
    Lookups, Removed, SCUTIL_TEXT, Theirs, effective, log_scutil, settled, split, tunnel,
};
use super::dynamic_store::Value;
use super::routes::{MacRoutes, servers_shown};
use super::routes_tests::{Cleanup, alone_as_root_in, ip, say, state_dir};
use crate::{Dns, Error, Routes, Verified, suite};

const SERVICE: &str = "io.github.nima-hs.ubc-vpn.test.every-name";
const VPN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);

fn as_root(test: &str, ran: &str, body: impl FnOnce()) {
    alone_as_root_in(module_path!(), test, ran, body);
}

/// [`SCUTIL_TEXT`] with a catch-all in front, as macOS shows one.
fn with_catch_all(server: &str, order: &str) -> String {
    let entry = format!(
        "DNS configuration\n\nresolver #1\n  nameserver[0] : {server}\n  \
         flags    : Supplemental, Request A records\n  \
         reach    : 0x00000002 (Reachable)\n{order}\n"
    );
    let shown = SCUTIL_TEXT.replacen("DNS configuration\n", "", 1);
    // Shown once an entry could come before it.
    let flags = "  flags    : Request A records\n  reach    : 0x00020002";
    let default = format!("  order    : 200000\n{flags}");
    entry + &shown.replacen(flags, &default, 1)
}

// Security rule: the catch-all is in effect only when it is the one there
// is, has exactly the resolvers, and comes before the network's own default
// resolver, so that the system asks it.
#[test]
fn the_catch_all_must_come_first_and_be_the_only_one() {
    let read = |text: &str| Effective::parse(text).expect("readable");
    let sends = |text: &str| read(text).sends_every_name(&[VPN]);
    assert_eq!(read(SCUTIL_TEXT).catch_alls().count(), 0);
    assert!(!sends(SCUTIL_TEXT), "none is there");
    let good = with_catch_all("192.0.2.53", "  order    : 101200\n");
    assert_eq!(read(&good).catch_alls().count(), 1);
    assert!(sends(&good));
    assert!(!read(&good).sends_every_name(&[VPN, VPN]), "one too many");
    assert!(!sends(&with_catch_all(
        "192.0.2.54",
        "  order    : 101200\n"
    )));
    // As late as the network's own, or later, also when it shows no order.
    for order in ["  order    : 200000\n", "  order    : 300000\n", ""] {
        assert!(!sends(&with_catch_all("192.0.2.53", order)), "{order:?}");
    }
    let earlier = good.replace("order    : 200000", "order    : 100");
    assert!(!sends(&earlier), "the network's own comes first");
    let unordered = good.replace("  order    : 200000\n", "");
    assert!(sends(&unordered), "the network's own shows no order");
    // A second one, even with the same servers, and even named by a dot.
    for domain in ["", "  domain   : .\n"] {
        let second = format!(
            "resolver #9\n{domain}  nameserver[0] : 192.0.2.53\n  \
             flags    : Supplemental, Request A records\n  order    : 102000\n\n\
             DNS configuration (for scoped"
        );
        let two = good.replace("DNS configuration (for scoped", &second);
        assert_eq!(read(&two).catch_alls().count(), 2, "{domain:?}");
        assert!(!sends(&two), "{domain:?}");
    }
    // Neither the network's own nor a scoped one is a catch-all.
    let own = good.replacen("Supplemental, ", "", 1);
    assert_eq!(read(&own).catch_alls().count(), 0);
    assert!(!sends(&own));
}

// Security rule: the servers the machine uses without the VPN, by which
// routes into a local network are judged, are the network's own and another
// program's for every name, and never full mode's own. One of ours is left
// out, not every resolver with the same servers.
#[test]
fn the_machines_servers_are_known_beside_the_catch_all() {
    let read = |text: &str| Effective::parse(text).expect("readable");
    let vpn = ["192.0.2.53".to_string()];
    let network = "198.51.100.1";
    assert_eq!(read(SCUTIL_TEXT).servers_without(None), [network]);
    assert_eq!(read(SCUTIL_TEXT).servers_without(Some(&vpn)), [network]);
    let order = "  order    : 101200\n";
    let ours = read(&with_catch_all("192.0.2.53", order));
    assert_eq!(ours.servers_without(Some(&vpn)), [network]);
    let theirs = read(&with_catch_all("192.0.2.99", order));
    let both = [network, "192.0.2.99"];
    assert_eq!(theirs.servers_without(None), both);
    assert_eq!(theirs.servers_without(Some(&vpn)), both);
    // The network's own server is the same as ours.
    let same = with_catch_all("192.0.2.53", order).replace(network, "192.0.2.53");
    assert_eq!(read(&same).servers_without(Some(&vpn)), ["192.0.2.53"]);
    // Two entries with the same servers: one is ours.
    let mut twice = ours.clone();
    twice.main.push(twice.main[0].clone());
    assert_eq!(twice.servers_without(Some(&vpn)), [network, "192.0.2.53"]);
    assert_eq!(Effective::default().servers_without(Some(&vpn)), [""; 0]);
}

// The entry: the resolvers, for the empty name alone, never searched.
#[test]
fn the_entry_takes_every_name() {
    let entry = Entry::every_name(&[VPN]);
    assert_eq!(entry.servers, ["192.0.2.53"]);
    assert_eq!(entry.domains, [""]);
    assert!(entry.no_search);
    assert_eq!(Entry::of(&entry.value()), entry);
    let domains = entry.value().field("SupplementalMatchDomains").cloned();
    let empty = Value::Array(vec![Value::String(String::new())]);
    assert_eq!(domains, Some(empty));
    // Never the split DNS entry's key.
    let dns = SessionDns::new(SERVICE);
    assert_ne!(dns.key(), dns.catch_all_key());
}

// Refused before anything is asked, so this needs no root.
#[test]
fn resolvers_that_are_not_valid_are_refused_first() {
    let dns = SessionDns::new(SERVICE);
    let refused = [
        vec![],
        vec![ip("0.0.0.0")],
        vec![VPN, ip("255.255.255.255")],
        vec![ip("224.0.0.251")],
    ];
    for resolvers in refused {
        let set = dns.set_catch_all_dns(&resolvers);
        assert_eq!(set, Err(Error::InvalidInput), "{resolvers:?}");
    }
}

// The shared rules, in the real resolver configuration: the catch-all takes
// every other name and gives it back, beside the split DNS, and somebody
// else's is reported and not fought.
#[test]
fn passes_the_shared_catch_all_suite() {
    as_root("passes_the_shared_catch_all_suite", "catch-all", || {
        let dir = state_dir("every-name");
        let _cleanup = Cleanup(vec![dir.clone()]);
        let dns = SessionDns::new(SERVICE);
        let _gone = [Removed(dns.key()), Removed(dns.catch_all_key())];
        let device = tunnel(&dir, 22);
        let lookups = Lookups::new(&device);
        let held = RefCell::new(None);
        let theirs = |there: bool| {
            *held.borrow_mut() = there.then(|| Theirs::set([192, 0, 2, 99], ""));
            let shown = || {
                let theirs = |r: &str| r == "192.0.2.99";
                effective()
                    .catch_alls()
                    .any(|r| r.nameservers.iter().any(|s| theirs(s)))
            };
            assert_eq!(settled(&there, shown), there, "their catch-all");
        };
        let resolvers_for = |name: &str| lookups.resolvers_for(name);
        suite::check_catch_all_dns(&dns, &device.name, &resolvers_for, &theirs);
        assert_eq!(effective().catch_alls().count(), 0);
    });
}

// Each entry is its own: setting the split DNS again keeps the catch-all,
// as a change of routes in full mode does; neither changes the search list;
// and somebody else's catch-all with the VPN's own servers is still told
// from ours.
#[test]
fn the_catch_all_stands_beside_the_split_dns() {
    as_root(
        "the_catch_all_stands_beside_the_split_dns",
        "catch-all beside",
        || {
            let dns = SessionDns::new(SERVICE);
            let _gone = [Removed(dns.key()), Removed(dns.catch_all_key())];
            let first = split([192, 0, 2, 53], &["suite.example"]);
            let second = split([192, 0, 2, 53], &["other.example"]);
            dns.clear_split_dns().expect("clear");
            let before = effective().search();
            // The servers the machine uses without the VPN stay known as
            // they are: the service judges routes by them.
            let servers = || servers_shown(dns.machine_servers());
            let servers_before = servers();

            dns.set_split_dns("utun-unused", &first).expect("set");
            dns.set_catch_all_dns(&[VPN]).expect("set the catch-all");
            log_scutil("with the catch-all");
            let set = [
                dns.catch_all_dns_matches(&[VPN]),
                dns.split_dns_matches(&first),
            ];
            dns.set_split_dns("utun-unused", &second)
                .expect("set again");
            let changed = [
                dns.catch_all_dns_matches(&[VPN]),
                dns.split_dns_matches(&second),
            ];
            let search = effective().search();
            thread::sleep(Duration::from_secs(3));
            let servers_during = servers();
            dns.clear_split_dns().expect("clear");
            let servers_after = servers();
            assert_eq!(set, [Verified::Yes; 2]);
            assert_eq!(changed, [Verified::Yes; 2]);
            assert_eq!(search, before, "the search list changed");
            assert_eq!(servers_during, servers_before, "the machine's servers");
            assert!(servers_before.is_some(), "the machine's servers");
            assert_eq!(servers_after, servers_before, "after the clear");
            assert_eq!(dns.catch_all_dns_matches(&[VPN]), Verified::No);
            assert_eq!(dns.foreign_catch_all(), Ok(false));

            let theirs = Theirs::set([192, 0, 2, 53], "");
            let shown = settled(&1, || effective().catch_alls().count());
            let foreign = dns.foreign_catch_all();
            let refused = dns.set_catch_all_dns(&[VPN]);
            let matches = dns.catch_all_dns_matches(&[VPN]);
            drop(theirs);
            assert_eq!(shown, 1);
            assert_eq!(foreign, Ok(true));
            assert_eq!(refused, Err(Error::AlreadyExists));
            assert_eq!(matches, Verified::No, "theirs, with our servers");
        },
    );
}

/// What leaves by the physical interface for DNS, as `tcpdump` sees it.
struct Capture {
    tcpdump: Child,
    file: std::path::PathBuf,
}

impl Capture {
    fn start(interface: &str, dir: &std::path::Path) -> Self {
        let file = dir.join("dns.txt");
        let out = std::fs::File::create(&file).expect("a file");
        let tcpdump = Command::new("/usr/sbin/tcpdump")
            .args(["-i", interface, "-n", "-l", "-s", "0", "port", "53"])
            .stdout(out)
            .stderr(Stdio::null())
            .spawn()
            .expect("start tcpdump");
        thread::sleep(Duration::from_secs(2));
        Self { tcpdump, file }
    }

    /// Whether a query about `name` has been seen.
    fn saw(&self, name: &str) -> bool {
        let text = std::fs::read_to_string(&self.file).expect("the capture");
        text.contains(name)
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        let _ = self.tcpdump.kill();
        let _ = self.tcpdump.wait();
    }
}

/// Looks `name` up through the system's resolver, for at most `limit`.
fn look_up(name: &str, limit: Duration) {
    let mut lookup = Command::new("/usr/bin/dscacheutil")
        .args(["-q", "host", "-a", "name", name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start dscacheutil");
    let started = std::time::Instant::now();
    while started.elapsed() < limit && lookup.try_wait().expect("wait").is_none() {
        thread::sleep(Duration::from_millis(100));
    }
    let _ = lookup.kill();
    let _ = lookup.wait();
}

// Security rule: with the catch-all no name is asked of the network's own
// resolver, seen on the physical interface itself: not when the VPN's
// resolver answers, and not when it does not. Without the catch-all the same
// capture sees the name leave.
#[test]
fn no_name_leaves_by_the_physical_interface() {
    as_root(
        "no_name_leaves_by_the_physical_interface",
        "catch-all no leak",
        || {
            let dir = state_dir("every-name-leak");
            let _cleanup = Cleanup(vec![dir.clone()]);
            std::fs::create_dir_all(&dir).expect("the folder");
            let physical = MacRoutes::unchecked(&dir).capture_physical(ip("198.51.100.1"));
            let physical = physical.expect("capture");
            let dns = SessionDns::new(SERVICE);
            let _gone = [Removed(dns.key()), Removed(dns.catch_all_key())];
            let device = tunnel(&dir, 23);
            let lookups = Lookups::new(&device);
            let capture = Capture::start(physical.interface(), &dir);
            let unique = std::process::id();
            let names = ["usual", "answered", "silent"].map(|n| format!("{n}{unique}.example"));

            look_up(&names[0], Duration::from_secs(5));
            let seen = settled(&true, || capture.saw(&names[0]));
            assert!(seen, "the capture does not see a name that leaves");

            dns.set_catch_all_dns(&[VPN]).expect("set the catch-all");
            // The resolver can hold a lookup for a while after its
            // configuration changes, as the shared suite allows for: a
            // lookup it held gives no resolver, and none that leaves.
            let answered = settled(&vec![VPN], || lookups.resolvers_for(&names[1]));
            // Nothing reads the device now, so nothing answers.
            look_up(&names[2], Duration::from_secs(12));
            thread::sleep(Duration::from_secs(1));
            let left = [&names[1], &names[2]].map(|name| capture.saw(name));
            dns.clear_catch_all_dns().expect("clear the catch-all");
            say(&format!("ANSWERED BY {answered:?}, LEFT {left:?}"));
            assert_eq!(answered, [VPN]);
            assert_eq!(left, [false; 2], "answered and silent");
        },
    );
}
