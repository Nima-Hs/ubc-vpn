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

/// The anchor the walk looks for in these tests, and Apple's beside it.
const OURS: &str = "com.apple/000.io.github.nima-hs.ubc-vpn.test";
const AIRDROP: &str = "com.apple/200.AirDrop";

/// Whether pf reaches [`OURS`] in rulesets made of `shown`: (path, what,
/// text). A ruleset not listed shows nothing; `None` as text fails.
fn reached(shown: &[(&str, Shown, Option<&str>)]) -> Result<bool> {
    let mut show =
        |path: &str, what: Shown| match shown.iter().find(|(p, w, _)| *p == path && *w == what) {
            Some((_, _, Some(text))) => Ok(text.to_string()),
            Some((_, _, None)) => Err(Error::PermissionDenied),
            None => Ok(String::new()),
        };
    reaches(OURS, &mut show)
}

/// An anchor rule that calls ours by its absolute path.
const DIRECT: &str = "anchor \"/com.apple/000.io.github.nima-hs.ubc-vpn.test\" all";

/// A chain of anchors `deep` long, each calling the next, the last ours.
fn chain(deep: usize) -> Vec<(&'static str, Shown, Option<&'static str>)> {
    let leak = |text: String| -> &'static str { Box::leak(text.into_boxed_str()) };
    let mut shown = vec![("", Shown::Rules, Some("anchor \"l\" all"))];
    for level in 1..=deep {
        let path = leak(vec!["l"; level].join("/"));
        let rules = if level == deep {
            DIRECT
        } else {
            "anchor \"l\" all"
        };
        shown.push((path, Shown::Rules, Some(rules)));
    }
    shown
}

/// `many/*` with `children` anchors under it, then `more/*`, then ours.
fn wide(children: usize) -> Vec<(&'static str, Shown, Option<&'static str>)> {
    let many: String = (0..children).map(|n| format!("  many/{n:02}\n")).collect();
    let main = format!("anchor \"many/*\" all\nanchor \"more/*\" all\n{DIRECT}");
    vec![
        ("", Shown::Rules, Some(&*Box::leak(main.into_boxed_str()))),
        (
            "many",
            Shown::Anchors,
            Some(&*Box::leak(many.into_boxed_str())),
        ),
    ]
}

/// macOS's ruleset with `rules` in its own place, ours, and AirDrop's.
fn apple(
    main: &'static str,
    earlier: Option<&'static str>,
) -> Vec<(&'static str, Shown, Option<&'static str>)> {
    let mut anchors =
        String::from("  com.apple/200.AirDrop\n  com.apple/000.io.github.nima-hs.ubc-vpn.test\n");
    if earlier.is_some() {
        anchors += "  com.apple/0.earlier\n";
    }
    let anchors: &'static str = Box::leak(anchors.into_boxed_str());
    let mut shown = vec![
        ("", Shown::Rules, Some(main)),
        (
            "",
            Shown::Nat,
            Some("nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all"),
        ),
        ("com.apple", Shown::Anchors, Some(anchors)),
        (AIRDROP, Shown::Rules, Some("pass out quick on lo0 all")),
    ];
    if let Some(rules) = earlier {
        shown.push(("com.apple/0.earlier", Shown::Rules, Some(rules)));
    }
    shown
}

// The anchor the tests load before theirs sorts before it, as Apple's own
// sort after the product's.
#[test]
fn the_anchors_sort_where_the_tests_need_them() {
    assert!(EARLIER < TEST_ANCHOR);
    assert_eq!(OURS, TEST_ANCHOR);
    for apple in [
        "com.apple/100.InternetSharing",
        AIRDROP,
        "com.apple/250.ApplicationFirewall",
    ] {
        assert!(PRODUCT_ANCHOR < apple, "{apple}");
    }
}

// Security rule (#396, condition 4): the block is in effect only when pf
// reaches the anchor with no rule evaluated before it that could pass DNS
// first: in the main ruleset, in an anchor it calls first, or in an anchor
// under `com.apple/` whose name comes first, nor any translation rule with
// `pass`. What cannot be read is not yes.
#[test]
fn the_block_counts_only_when_pf_reaches_it() {
    assert_eq!(
        reached(&apple(MAIN, None)),
        Ok(true),
        "AirDrop's comes after"
    );
    assert_eq!(reached(&[]), Ok(false), "nothing loaded");
    let ahead = format!("pass out quick all\n{MAIN}");
    let ahead: &'static str = Box::leak(ahead.into_boxed_str());
    assert_eq!(
        reached(&apple(ahead, None)),
        Ok(false),
        "a quick pass before it"
    );
    for harmless in [
        "pass out all",
        "block drop out quick proto icmp all",
        "pass in quick proto udp from any to any port = 53",
        "pass out quick proto icmp all",
        "pass out quick proto udp from any port = 53 to any port = 5353",
    ] {
        let main: &'static str = Box::leak(format!("{harmless}\n{MAIN}").into_boxed_str());
        assert_eq!(reached(&apple(main, None)), Ok(true), "{harmless}");
    }
    for passing in [
        "pass out quick proto udp from any to any port = 53",
        "pass quick proto tcp from any to any port = 853",
        "pass out quick proto udp from any to any port = domain",
        "pass out quick proto udp from any to any port 1:100",
        "pass out quick on en0 all",
    ] {
        let earlier: &'static str = Box::leak(passing.to_string().into_boxed_str());
        assert_eq!(
            reached(&apple(MAIN, Some(earlier))),
            Ok(false),
            "earlier: {passing}"
        );
        let main: &'static str = Box::leak(format!("{passing}\n{MAIN}").into_boxed_str());
        assert_eq!(reached(&apple(main, None)), Ok(false), "main: {passing}");
    }

    // An anchor called before macOS's, and one in it.
    let called = format!("anchor \"other\" all\n{MAIN}");
    let called: &'static str = Box::leak(called.into_boxed_str());
    let mut shown = apple(called, None);
    shown.push(("other", Shown::Rules, Some("anchor \"inner\" all")));
    shown.push(("other/inner", Shown::Rules, Some("pass out quick all")));
    assert_eq!(reached(&shown), Ok(false), "a pass two anchors down");
    let quick = format!("anchor \"other\" quick all\n{MAIN}");
    let quick: &'static str = Box::leak(quick.into_boxed_str());
    let mut shown = apple(quick, None);
    shown.push(("other", Shown::Rules, Some("pass out all")));
    assert_eq!(reached(&shown), Ok(false), "a pass in a quick anchor");
    let mut shown = apple(called, None);
    shown.push(("other", Shown::Rules, None));
    assert!(reached(&shown).is_err(), "an anchor that cannot be read");
    let mut shown = apple(quick, None);
    shown.push(("other", Shown::Rules, Some("anchor \"inner\" all")));
    shown.push(("other/inner", Shown::Rules, Some("pass out all")));
    assert_eq!(
        reached(&shown),
        Ok(false),
        "a pass in an anchor in a quick anchor"
    );

    // Ours reached only by anchor rules with no conditions.
    for (rule, wanted) in [
        ("anchor \"com.apple/*\" quick all", Ok(true)),
        ("anchor \"com.apple/*\" in all", Ok(false)),
        ("anchor \"com.apple/*\" on lo0 all", Ok(false)),
        ("anchor \"com.apple/*\" inet all", Ok(false)),
    ] {
        assert_eq!(
            reached(&apple(rule, None)),
            wanted,
            "a conditional anchor: {rule}"
        );
    }
    let mut shown = vec![("", Shown::Rules, Some("anchor \"path\" in all"))];
    shown.push(("path", Shown::Rules, Some(DIRECT)));
    assert_eq!(
        reached(&shown),
        Ok(false),
        "a conditional anchor on the path"
    );

    // Too much to read is not yes.
    assert_eq!(reached(&chain(3)), Ok(true), "a short chain");
    assert_eq!(reached(&chain(9)), Ok(false), "a 9-deep chain");
    let looped = [
        (
            "",
            Shown::Rules,
            Some("anchor \"x\" all\nanchor \"/com.apple/000.io.github.nima-hs.ubc-vpn.test\" all"),
        ),
        ("x", Shown::Rules, Some("anchor \"/x\" all")),
    ];
    assert_eq!(reached(&looped), Ok(false), "an anchor that calls itself");
    // Read in order: the main translation rules, the main rules, the list
    // under `many`, then each child. With 64 children the limit comes while
    // reading them; with 61, just as `more/*` is to be listed.
    assert_eq!(
        reached(&wide(64)),
        Ok(false),
        "a /* anchor with 64 children"
    );
    assert_eq!(reached(&wide(61)), Ok(false), "a /* anchor past the limit");

    // Translation that passes, wherever it is.
    let mut shown = apple(MAIN, None);
    shown[1] = (
        "",
        Shown::Nat,
        Some("nat pass on en0 inet from any to any -> 192.0.2.1"),
    );
    assert_eq!(reached(&shown), Ok(false), "nat pass");
    let mut shown = apple(MAIN, None);
    shown.push((
        AIRDROP,
        Shown::Nat,
        Some("rdr pass on en0 inet proto udp from any to any port = 53 -> 192.0.2.1"),
    ));
    assert_eq!(reached(&shown), Ok(false), "rdr pass in an anchor");
    let mut shown = apple(MAIN, None);
    shown.push((
        AIRDROP,
        Shown::Nat,
        Some("nat on en0 inet from any to any -> 192.0.2.1"),
    ));
    assert_eq!(reached(&shown), Ok(true), "nat without pass");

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
pub(crate) struct PfAsItWas {
    on: bool,
}

impl PfAsItWas {
    pub(crate) fn now() -> Self {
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

/// An anchor under `com.apple/` that pf evaluates before the tests' own.
const EARLIER: &str = "com.apple/0.io.github.nima-hs.ubc-vpn.earlier";

/// An anchor whose rules are flushed when this goes, however the test ends.
struct Flushed(&'static str);

impl Drop for Flushed {
    fn drop(&mut self) {
        let _ = pfctl(&["-a", self.0, "-F", "all"], None);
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

            // A quick pass in an anchor pf evaluates before ours, and a
            // translation rule that passes, which skips filtering.
            let earlier = Flushed(EARLIER);
            let pass = "pass out quick proto { tcp udp } to any port 53\n";
            pfctl(&["-a", earlier.0, "-f", "-"], Some(pass)).expect("load an earlier anchor");
            let earlier_pass = MacDns.dns_block_matches(&tunnel);
            pfctl(&["-a", earlier.0, "-F", "all"], None).expect("flush it");
            let nat = "nat pass on lo0 inet from any to 192.0.2.1 -> 127.0.0.1\n";
            pfctl(&["-a", earlier.0, "-f", "-"], Some(nat)).expect("load a nat pass");
            let nat_pass = MacDns.dns_block_matches(&tunnel);
            drop(earlier);
            let cleared = MacDns.dns_block_matches(&tunnel);

            // Rules that let DNS out by a card too, as no block writes.
            let card = route_socket::interfaces()
                .expect("the interfaces")
                .into_iter()
                .find(|i| {
                    i.flags & libc::IFF_BROADCAST != 0 && i.flags & libc::IFF_POINTOPOINT == 0
                })
                .expect("a card")
                .name;
            let through_card = rules(&[tunnel.clone(), card.clone()]);
            pfctl(&["-a", ANCHOR, "-f", "-"], Some(&through_card)).expect("load a card's pass");
            let card_through = MacDns.dns_block_matches(&tunnel);
            let reblocked = MacDns.block_dns(&tunnel);
            let as_before = MacDns.dns_block_matches(&tunnel);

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
                 reached {reached:?}, earlier {earlier_pass:?}, nat {nat_pass:?}, \
                 cleared {cleared:?}, {card} {card_through:?}, as before {as_before:?}, \
                 after {after:?}"
            ));
            assert_eq!(before, Verified::Yes, "blocked");
            assert_eq!(off, Verified::No, "pf switched off");
            assert_eq!(mended, Ok(()), "block again");
            assert_eq!(on_again, Verified::Yes, "pf on again");
            assert_eq!(passed_first, Verified::No, "the anchor not reached");
            assert_eq!(reached, Verified::Yes, "reached again");
            assert_eq!(earlier_pass, Verified::No, "a pass in an earlier anchor");
            assert_eq!(nat_pass, Verified::No, "a nat pass");
            assert_eq!(cleared, Verified::Yes, "the earlier anchor emptied");
            assert_eq!(card_through, Verified::No, "a card let through");
            assert_eq!(reblocked, Ok(()), "block as before");
            assert_eq!(as_before, Verified::Yes, "blocked as before");
            assert_eq!(removed, Ok(()), "unblock with a dropped reference");
            assert_eq!(after, Verified::No, "unblocked");
        },
    );
}
