//! Tests of full mode's DNS block on macOS. The first need nothing; the
//! rest change pf, need root, and run only on GitHub's macOS runners. CI
//! requires their names, in `.github/ran/platform-unix/macos/dns-block.txt`.

use std::process::Command;

use super::super::dns::MacDns;
use super::super::route_socket::Kind;
use super::super::routes_tests::{UP, alone_as_root_in, interface, say, utun};
use super::*;
use crate::Dns;

/// What `pfctl -s rules` showed for rules of this form on macOS 15 and 26.
const SHOWN: &str = "\
pass out quick on utun40 proto udp from any to any port = 53 no state
block return out quick proto tcp from any to any port = 53
block return out quick proto tcp from any to any port = 853
block return out quick proto udp from any to any port = 53
block return out quick proto udp from any to any port = 853
No ALTQ support in kernel
ALTQ related functions disabled";

/// The main ruleset of `/etc/pf.conf`, as `pfctl -s rules` shows it.
const MAIN: &str = "\
scrub-anchor \"com.apple/*\" all fragment reassemble
anchor \"com.apple/*\" all
No ALTQ support in kernel
ALTQ related functions disabled";

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(ToString::to_string).collect()
}

const TUNNEL: Kind = Kind {
    kind: IFT_OTHER,
    family: FAMILY_UTUN,
};

// The rules read back as pfctl shows them: each protocol, then each port.
#[test]
fn the_rules_read_back_as_pfctl_shows_them() {
    let lines = rule_lines(SHOWN);
    assert_eq!(lines.len(), 5, "the notes about ALTQ are not rules");
    assert_eq!(&shown_rules(&[])[..], &lines[1..]);
    let free = names(&["lo0", "utun4"]);
    let shown = shown_rules(&free);
    assert_eq!(shown.len(), 12);
    assert_eq!(
        shown[0],
        "pass out quick on lo0 proto tcp from any to any port = 53 no state"
    );
    assert_eq!(
        shown[7],
        "pass out quick on utun4 proto udp from any to any port = 853 no state"
    );
    assert_eq!(free_in(&shown), Some(free.clone()));
    let text = rules(&free);
    assert_eq!(text.lines().count(), 3);
    assert!(text.ends_with("block return out quick proto { tcp udp } to any port { 53 853 }\n"));
}

// Security rule: rules under the anchor that are not exactly ours, as one
// changed behind the product's back, are not read as ours.
#[test]
fn rules_that_are_not_ours_are_told_apart() {
    let free = names(&["lo0", "utun4"]);
    let mut shown = shown_rules(&free);
    shown.push("pass out quick all".to_string());
    assert_eq!(free_in(&shown), None);
    let mut short = shown_rules(&free);
    short.remove(9);
    let read = free_in(&short).expect("the same form");
    assert_ne!(shown_rules(&read), short, "a rule missing");
    let mut open = shown_rules(&free);
    open[8] = open[8].replace("block return", "block return in");
    assert_eq!(free_in(&open), None);
}

// Security rule: only a point-to-point interface the kernel made as a
// program's tunnel is let through. Never one by its name, nor the OS's own
// IPsec tunnels, nor one whose kind cannot be read.
#[test]
fn only_software_tunnels_are_let_through() {
    let p2p = UP | libc::IFF_POINTOPOINT;
    let tunnel = interface("utun4", 9, p2p);
    assert!(is_software_tunnel(&tunnel, Ok(TUNNEL)));
    let ipsec = Kind {
        family: FAMILY_UTUN + 1,
        ..TUNNEL
    };
    assert!(!is_software_tunnel(&tunnel, Ok(ipsec)));
    let ethernet = Kind { kind: 6, family: 2 };
    assert!(!is_software_tunnel(&tunnel, Ok(ethernet)));
    assert!(!is_software_tunnel(&tunnel, Err(Error::NotFound)));
    let broadcast = interface("utun5", 9, UP | libc::IFF_BROADCAST);
    assert!(!is_software_tunnel(&broadcast, Ok(TUNNEL)));

    let interfaces = [
        interface("lo0", 1, UP | libc::IFF_LOOPBACK),
        interface("en0", 4, UP | libc::IFF_BROADCAST),
        interface("utun3", 8, p2p),
        interface("utun4", 9, p2p),
        interface("ipsec0", 10, p2p),
    ];
    let kind = |name: &str| match name {
        "utun3" | "utun4" => Ok(TUNNEL),
        "ipsec0" => Ok(ipsec),
        _ => Ok(ethernet),
    };
    let free = let_through(&interfaces, "utun4", kind);
    assert_eq!(
        free,
        names(&["utun4", "lo0", "utun3"]),
        "the block's own first"
    );
    let free = let_through(&interfaces, "utun3", kind);
    assert_eq!(free, names(&["utun3", "lo0", "utun4"]));
}

// Security rule: the block is in effect only when pf is on and its own
// ruleset reaches the anchor.
#[test]
fn the_block_counts_only_when_pf_reaches_it() {
    assert!(reaches(MAIN));
    assert!(!reaches(""), "nothing loaded");
    let ahead = format!("pass out quick all\n{MAIN}");
    assert!(!reaches(&ahead), "a quick pass before it");
    let not_quick = format!("pass out all\n{MAIN}");
    assert!(reaches(&not_quick));
    let blocked_first = format!("block drop out quick proto icmp all\n{MAIN}");
    assert!(reaches(&blocked_first));
    assert!(is_on(
        "Status: Enabled for 0 days 00:00:01          Debug: Urgent"
    ));
    assert!(!is_on(
        "Status: Disabled for 0 days 00:00:01          Debug: Urgent"
    ));
    assert!(!is_on(""));
}

#[test]
fn reads_the_reference_pfctl_gives() {
    let said = "No ALTQ support in kernel\nToken : 16877465705942979678\npf enabled\n";
    assert_eq!(token_in(said).as_deref(), Some("16877465705942979678"));
    assert_eq!(token_in("pf enabled\n"), None);
    assert_eq!(token_in("Token : 12x\n"), None);
}

// ---------------------------------------------------------------------------
// The real pf: these need root.

/// The test's own anchor, and pf as it was, given back when dropped.
struct PfAsItWas {
    on: bool,
}

impl PfAsItWas {
    fn now() -> Self {
        let info = pfctl(&["-s", "info"], None).expect("pf's state");
        Self { on: is_on(&info) }
    }
}

impl Drop for PfAsItWas {
    fn drop(&mut self) {
        let _ = MacDns.unblock_dns();
        // The system's own ruleset again, as macOS loads it.
        let _ = pfctl(&["-f", "/etc/pf.conf"], None);
        let switch = if self.on { "-e" } else { "-d" };
        let _ = pfctl(&[switch], None);
    }
}

fn system(program: &str, args: &[&str]) {
    let status = Command::new(program).args(args).status().expect(program);
    assert!(status.success(), "{program} {args:?}: {status}");
}

fn as_root(test: &str, ran: &str, body: impl FnOnce()) {
    alone_as_root_in(module_path!(), test, ran, body);
}

// Security rule: no test, even one run as root where the product is in
// use, can change or remove the product's block: tests use an anchor of
// their own, which macOS's ruleset reaches too.
#[test]
fn tests_use_an_anchor_of_their_own() {
    assert_eq!(ANCHOR, TEST_ANCHOR);
    assert_ne!(TEST_ANCHOR, PRODUCT_ANCHOR);
    for anchor in [TEST_ANCHOR, PRODUCT_ANCHOR] {
        assert!(anchor.starts_with("com.apple/"), "{anchor}");
    }
}

// Security rule (#396, condition 4): what turns a block off without changing
// its rules is seen. pf switched off makes it not in effect, and so does a
// rule before the anchor that ends the evaluation, until each is undone.
#[test]
fn a_block_that_pf_no_longer_applies_is_not_in_effect() {
    as_root(
        "a_block_that_pf_no_longer_applies_is_not_in_effect",
        "dns block bypassed",
        || {
            let _was = PfAsItWas::now();
            let device = utun();
            let tunnel = device.name.clone();
            system(
                "/sbin/ifconfig",
                &[&tunnel, "198.18.3.1", "198.18.3.1", "up"],
            );
            assert_eq!(MacDns.block_dns(&tunnel), Ok(()));
            let before = MacDns.dns_block_matches(&tunnel);
            if before != Verified::Yes {
                for args in [
                    &["-a", ANCHOR, "-s", "rules"][..],
                    &["-s", "rules"],
                    &["-s", "info"],
                ] {
                    say(&format!("PFCTL {args:?}: {:?}", pfctl(args, None)));
                }
            }

            // Switched off, its reference is dropped: blocking again takes
            // a new one, and unblocking later still succeeds.
            pfctl(&["-d"], None).expect("switch pf off");
            let off = MacDns.dns_block_matches(&tunnel);
            let mended = MacDns.block_dns(&tunnel);
            let on_again = MacDns.dns_block_matches(&tunnel);

            // macOS's own ruleset, with a rule ahead of its anchor.
            let ahead = format!("pass out quick all\n{APPLE_ANCHORS}\n");
            pfctl(&["-f", "-"], Some(&ahead)).expect("load a rule ahead");
            let passed_first = MacDns.dns_block_matches(&tunnel);
            pfctl(&["-f", "/etc/pf.conf"], None).expect("load pf.conf");
            let reached = MacDns.dns_block_matches(&tunnel);

            // Switched off and on again by someone else, pf is on, but the
            // reference held is dropped: unblocking still succeeds. pf may
            // be off already if the block above did not turn it on, which
            // the checks below report, so switching off may fail.
            let _ = pfctl(&["-d"], None);
            pfctl(&["-e"], None).expect("switch pf on");
            let removed = MacDns.unblock_dns();
            let after = MacDns.dns_block_matches(&tunnel);
            say(&format!(
                "BLOCK before {before:?}, off {off:?}, on {on_again:?}, ahead {passed_first:?}, \
                 reached {reached:?}, after {after:?}"
            ));
            assert_eq!(before, Verified::Yes, "blocked");
            assert_eq!(off, Verified::No, "pf switched off");
            assert_eq!(mended, Ok(()), "block again");
            assert_eq!(on_again, Verified::Yes, "pf on again");
            assert_eq!(passed_first, Verified::No, "the anchor not reached");
            assert_eq!(reached, Verified::Yes, "reached again");
            assert_eq!(removed, Ok(()), "unblock with a dropped reference");
            assert_eq!(after, Verified::No, "unblocked");
        },
    );
}
