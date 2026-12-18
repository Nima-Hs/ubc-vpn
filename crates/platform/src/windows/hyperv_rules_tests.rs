//! Tests of the Hyper-V rules for forwarded DNS: what they block, and when
//! they are in effect.

use std::net::IpAddr;

use super::dns::forwarded_answer;
use super::dns_https::Route;
use super::hyperv_firewall;
use super::hyperv_rules::*;
use super::management::{self, Field};
use crate::{DnsBlock, Error, Verified, VmFirewall};

const CARD: u64 = 6;
const TUNNEL: u64 = 100;
const OTHER: u64 = 200;

fn route(network: &str, prefix_len: u8, interface: u64) -> Route {
    Route {
        network: network.parse().unwrap(),
        prefix_len,
        interface,
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// A machine on a home network and a WSL network, with full mode's halves,
/// another tunnel's network, loopback and a default route.
fn routes() -> Vec<Route> {
    vec![
        route("0.0.0.0", 0, CARD),
        route("0.0.0.0", 1, TUNNEL),
        route("128.0.0.0", 1, TUNNEL),
        route("::", 1, TUNNEL),
        route("192.0.2.0", 24, CARD),
        route("198.51.100.0", 24, 7),
        route("100.64.0.0", 10, OTHER),
        route("127.0.0.0", 8, 1),
        route("::1", 128, 1),
        route("2001:db8::", 64, CARD),
    ]
}

// Security rule: forwarded DNS is blocked to every address a route more
// specific than the halves takes by an interface that is not let through.
// The numbers are written out, so a wrong rule fails.
#[test]
fn what_is_blocked_is_what_leaves_around_the_halves() {
    let host = [ip("192.0.2.10"), ip("198.51.100.1"), ip("2001:db8::10")];
    let blocked = blocked(&routes(), &[TUNNEL, OTHER], &host);
    assert_eq!(
        blocked,
        [
            "192.0.2.0-192.0.2.9",
            "192.0.2.11-192.0.2.255",
            "198.51.100.0",
            "198.51.100.2-198.51.100.255",
            "2001:db8::-2001:db8::f",
            "2001:db8::11-2001:db8::ffff:ffff:ffff:ffff",
        ]
    );
}

#[test]
fn routes_that_touch_are_one_range() {
    let routes = [route("192.0.2.0", 25, CARD), route("192.0.2.128", 25, 7)];
    assert_eq!(blocked(&routes, &[], &[]), ["192.0.2.0-192.0.2.255"]);
    let inside = [route("192.0.2.0", 24, CARD), route("192.0.2.64", 26, 7)];
    assert_eq!(blocked(&inside, &[], &[]), ["192.0.2.0-192.0.2.255"]);
    let edges = [ip("192.0.2.0"), ip("192.0.2.255")];
    assert_eq!(blocked(&inside, &[], &edges), ["192.0.2.1-192.0.2.254"]);
}

// A half of another interface's ties with ours, and the halves win.
#[test]
fn a_route_as_wide_as_a_half_is_not_around_it() {
    let halves = [route("0.0.0.0", 1, CARD), route("8000::", 1, CARD)];
    assert_eq!(blocked(&halves, &[], &[]), Vec::<String>::new());
}

#[test]
fn an_address_cuts_only_its_own_family() {
    // `::/96` holds numbers as small as IPv4 addresses.
    let routes = [route("::", 96, CARD)];
    let host = [ip("192.0.2.10")];
    assert_eq!(blocked(&routes, &[], &host), ["::-::ffff:ffff"]);
}

#[test]
fn nothing_to_block_writes_no_rule() {
    assert_eq!(
        blocked(&routes()[..4], &[TUNNEL], &[]),
        Vec::<String>::new()
    );
    assert_eq!(plan('a', &[]), []);
}

fn remote() -> Vec<String> {
    vec!["192.0.2.0-192.0.2.255".to_string()]
}

// Security rule: the rules block outbound TCP and UDP to ports 53 and 853,
// from every VM creator, before allow rules of the default priority.
#[test]
fn the_rules_block_dns_from_every_vm() {
    let rules = plan('a', &remote());
    assert_eq!(rules.len(), 2);
    for (rule, protocol) in rules.iter().zip(["TCP", "UDP"]) {
        assert_eq!(rule.protocol, protocol);
        assert_eq!(rule.name, format!("{PREFIX}-a-{}", protocol.to_lowercase()));
        assert_eq!((rule.enabled, rule.direction, rule.action), (1, 2, 4));
        assert_eq!(rule.priority, 1);
        assert_eq!(rule.creator, "{00000000-0000-0000-0000-000000000000}");
        assert_eq!(rule.remote_ports, ["53", "853"]);
        assert_eq!(rule.remote_addresses, remote());
        assert!(rule.local_addresses.is_empty() && rule.local_ports.is_empty());
        assert_eq!(rule.profiles, 0);
    }
}

fn setting(creator: &str, enabled: u32, local_rules: Option<u32>) -> Setting {
    Setting {
        creator: creator.to_string(),
        enabled,
        local_rules,
    }
}

/// What Windows shows with our rules in effect, beside WSL's settings.
fn seen() -> Seen {
    Seen {
        rules: plan('a', &remote()),
        settings: vec![setting(WSL, 1, None), setting(WSL, 1, Some(1))],
    }
}

#[test]
fn our_rules_in_effect_are_read_as_such() {
    let wanted = plan('a', &remote());
    assert_eq!(judge(&seen(), &wanted), Verdict::InEffect);
    // As Windows may write them back.
    let mut seen = seen();
    for rule in &mut seen.rules {
        rule.remote_addresses = vec!["192.0.2.0/24".to_string()];
        rule.local_addresses = vec!["Any".to_string()];
        rule.local_ports = vec!["Any".to_string()];
        rule.creator = rule.creator.to_lowercase();
        rule.protocol = rule.protocol.to_lowercase();
    }
    assert_eq!(judge(&seen, &wanted), Verdict::InEffect);
}

// Security rule: the answer is what Windows has.
#[test]
fn a_rule_changed_or_gone_is_seen() {
    let wanted = plan('a', &remote());
    type Change = fn(&mut Seen);
    let changes: [(&str, Change); 9] = [
        ("gone", |seen| drop(seen.rules.remove(0))),
        ("none", |seen| seen.rules.clear()),
        ("disabled", |seen| seen.rules[0].enabled = 2),
        ("allowing", |seen| seen.rules[0].action = 2),
        ("inbound", |seen| seen.rules[0].direction = 1),
        ("later", |seen| seen.rules[0].priority = 3),
        ("fewer addresses", |seen| {
            seen.rules[0].remote_addresses = vec!["192.0.2.0".into()]
        }),
        ("one port", |seen| {
            seen.rules[0].remote_ports = vec!["53".into()]
        }),
        ("one more of ours", |seen| {
            let mut more = seen.rules[0].clone();
            more.name = format!("{PREFIX}-b-tcp");
            seen.rules.push(more);
        }),
    ];
    for (what, change) in changes {
        let mut seen = seen();
        change(&mut seen);
        assert_eq!(judge(&seen, &wanted), Verdict::Changed, "{what}");
    }
}

// Security rule: with a VM creator's firewall off its rules do nothing, and
// the owner chose to refuse full mode then.
#[test]
fn a_vm_creators_firewall_that_is_off_is_named() {
    let wanted = plan('a', &remote());
    let other = "{9E288F02-CE00-4D9E-BE2B-14CE463B0298}";
    for (settings, kind) in [
        (vec![setting(WSL, 0, None)], VmFirewall::Wsl),
        (vec![setting(&WSL.to_lowercase(), 0, None)], VmFirewall::Wsl),
        (
            vec![setting(WSL, 1, Some(1)), setting(WSL, 0, Some(1))],
            VmFirewall::Wsl,
        ),
        (
            vec![setting(other, 0, None), setting(WSL, 0, None)],
            VmFirewall::Wsl,
        ),
        (
            vec![setting(WSL, 1, None), setting(other, 0, None)],
            VmFirewall::Other,
        ),
    ] {
        let seen = Seen { settings, ..seen() };
        assert_eq!(firewall_off(&seen), Some(kind));
        assert_eq!(judge(&seen, &wanted), Verdict::FirewallOff(kind));
    }
    // Not configured is on.
    let seen = Seen {
        settings: vec![setting(WSL, 2, Some(2))],
        ..seen()
    };
    assert_eq!(firewall_off(&seen), None);
    assert_eq!(judge(&seen, &wanted), Verdict::InEffect);
}

#[test]
fn a_policy_that_ignores_local_rules_is_seen() {
    let wanted = plan('a', &remote());
    let seen = Seen {
        settings: vec![setting(WSL, 1, Some(0))],
        ..seen()
    };
    assert_eq!(judge(&seen, &wanted), Verdict::LocalRulesIgnored);
}

/// Somebody else's outbound allow rule for DNS, evaluated with ours.
fn theirs() -> Rule {
    Rule {
        name: "{AAAAAAAA-0000-0000-0000-000000000000}".to_string(),
        action: 2,
        remote_addresses: Vec::new(),
        ..plan('a', &remote())[1].clone()
    }
}

// Security rule: an allow rule evaluated before ours, or with them, lets
// DNS out whatever ours say.
#[test]
fn an_allow_rule_first_for_dns_overrules() {
    let wanted = plan('a', &remote());
    type Change = fn(&mut Rule);
    let changes: [Change; 8] = [
        |_| {},
        |rule| rule.priority = 0,
        |rule| rule.remote_addresses = vec!["Any".into()],
        |rule| rule.remote_addresses = vec!["192.0.2.53".into()],
        |rule| rule.remote_addresses = vec!["nonsense".into()],
        |rule| rule.remote_ports = vec!["1-100".into()],
        |rule| rule.remote_ports = Vec::new(),
        |rule| rule.protocol = "Any".into(),
    ];
    for change in changes {
        let mut rule = theirs();
        change(&mut rule);
        let mut seen = seen();
        seen.rules.push(rule.clone());
        assert_eq!(judge(&seen, &wanted), Verdict::Overruled, "{rule:?}");
    }
}

// What ordinary products and users add must not refuse full mode.
#[test]
fn other_rules_that_let_no_dns_out_first_are_harmless() {
    let wanted = plan('a', &remote());
    type Change = fn(&mut Rule);
    let changes: [Change; 8] = [
        |rule| rule.priority = 2,
        |rule| rule.action = 4,
        |rule| rule.direction = 1,
        |rule| rule.enabled = 2,
        |rule| rule.remote_ports = vec!["443".into()],
        |rule| rule.remote_addresses = vec!["198.51.100.0/24".into()],
        |rule| rule.protocol = "1".into(),
        |rule| rule.protocol = "ICMPv4".into(),
    ];
    for change in changes {
        let mut rule = theirs();
        change(&mut rule);
        let mut seen = seen();
        seen.rules.push(rule.clone());
        assert_eq!(judge(&seen, &wanted), Verdict::InEffect, "{rule:?}");
    }
    // A protocol this does not read is taken to match.
    let mut seen = seen();
    seen.rules.push(Rule {
        protocol: "GRE?".into(),
        ..theirs()
    });
    assert_eq!(judge(&seen, &wanted), Verdict::Overruled);
}

/// Windows' own rules, as a GitHub runner has them.
fn windows_own(name: &str, action: u32, priority: u32, remote: &[&str]) -> Rule {
    Rule {
        name: name.to_string(),
        enabled: 1,
        direction: 2,
        action,
        priority,
        creator: String::new(),
        protocol: "Any".to_string(),
        local_addresses: Vec::new(),
        local_ports: Vec::new(),
        remote_addresses: remote.iter().map(ToString::to_string).collect(),
        remote_ports: Vec::new(),
        profiles: 0,
    }
}

// Rules for constrained interfaces alone are not counted, under their names
// only: the same rule under another name overrules.
#[test]
fn windows_own_rules_as_a_runner_has_them_leave_ours_in_effect() {
    let wanted = plan('a', &remote());
    let local = ["LocalSubnet", "127.0.0.0-127.255.255.255", "::1"];
    let loopback = ["127.0.0.0-127.255.255.255", "::1"];
    let mut seen = seen();
    seen.rules.extend([
        windows_own(CONSTRAINED[0], 2, 1, &local),
        windows_own(
            "MPSSVC_CONSTRAINED_INTERFACE_RULE_OUTBOUND_BLOCK",
            4,
            2,
            &[],
        ),
        windows_own("MPSSVC_LOOPBACK_RULE_OUT", 2, 0, &loopback),
    ]);
    assert_eq!(judge(&seen, &wanted), Verdict::InEffect);
    let near = [
        "SOMEBODY_ELSE",
        "MPSSVC_CONSTRAINED_INTERFACE_RULE_OUTBOUND_ALLOW_2",
        "MPSSVC_CONSTRAINED_INTERFACE_RULE_OUTBOUND_ALLOW ",
        "mpssvc_constrained_interface_rule_outbound_allow",
        "MPSSVC_OTHER",
    ];
    for name in near {
        let mut seen = seen.clone();
        seen.rules.push(windows_own(name, 2, 1, &local));
        assert_eq!(judge(&seen, &wanted), Verdict::Overruled, "{name}");
    }
}

// Security rule: full mode is refused when a VM creator's firewall is off,
// whatever else is so, and a Windows without the Hyper-V firewall is a gap
// that is said.
#[test]
fn the_answer_names_a_firewall_that_is_off_first() {
    let off = Seen {
        settings: vec![setting(WSL, 0, None)],
        ..seen()
    };
    for https in [DnsBlock::Possible, DnsBlock::OtherPort] {
        let refused = DnsBlock::VmFirewallOff(VmFirewall::Wsl);
        assert_eq!(possible(Some(&off), https), refused);
        assert_eq!(possible(Some(&seen()), https), https);
    }
    assert_eq!(
        possible(None, DnsBlock::Possible),
        DnsBlock::ForwardedNotBlocked
    );
    assert_eq!(possible(None, DnsBlock::OtherPort), DnsBlock::OtherPort);
}

// One generation is written while the other may still be there; with both
// left by a run that died, ours of the one written go first.
#[test]
fn the_next_generation_is_one_not_there() {
    let name = |generation| rule_name(generation, "TCP");
    let other = "SOMEBODY_ELSE".to_string();
    assert_eq!(next_generation(&[]), ('a', false));
    assert_eq!(next_generation(std::slice::from_ref(&other)), ('a', false));
    assert_eq!(next_generation(&[name('a')]), ('b', false));
    assert_eq!(next_generation(&[name('b'), other]), ('a', false));
    assert_eq!(next_generation(&[name('a'), name('b')]), ('a', true));
}

#[test]
fn the_names_never_change_and_tests_have_their_own() {
    assert_eq!(PRODUCT_PREFIX, "{6F3B1C2A-7E4D-4B19-9C55-0D1E2F3A4B0A}");
    assert_eq!(PREFIX, TEST_PREFIX);
    assert_ne!(PRODUCT_PREFIX, TEST_PREFIX);
    assert!(is_ours(&rule_name('b', "UDP")));
    assert!(!is_ours(&PRODUCT_PREFIX.to_lowercase()));
    assert_eq!(WSL, "{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}");
}

// MI may give an empty array as a null pointer, which a slice must not be
// made from.
#[test]
fn an_empty_array_of_texts_may_be_null() {
    // SAFETY: a null pointer is allowed, with any size.
    assert!(unsafe { management::texts(std::ptr::null(), 0) }.is_empty());
    // SAFETY: as above.
    assert!(unsafe { management::texts(std::ptr::null(), 3) }.is_empty());
    let mut one: Vec<u16> = "192.0.2.53\0".encode_utf16().collect();
    let pointers = [one.as_mut_ptr(), std::ptr::null_mut()];
    // SAFETY: two pointers, a live string and a null one.
    let read = unsafe { management::texts(pointers.as_ptr(), 2) };
    assert_eq!(read, ["192.0.2.53", ""]);
}

// Security rule: a value of a type this does not read is an error, not the
// default that leaves a VM creator's firewall on or a rule harmless. Only
// an empty value is not configured.
#[test]
fn a_value_of_another_type_is_an_error() {
    const MI_BOOLEAN: i32 = 0;
    let odd = Field::Unread(MI_BOOLEAN);
    let name = Field::Text(WSL.into());
    assert!(hyperv_firewall::setting(&[name.clone(), odd.clone()]).is_err());
    let local = [name.clone(), Field::Number(1), odd.clone()];
    assert!(hyperv_firewall::setting(&local).is_err());
    let empty = hyperv_firewall::setting(&[name, Field::Null]).unwrap();
    assert_ne!(empty.enabled, 0);
    let row = |at: usize, value: Field| {
        let mut row = vec![Field::Null; 12];
        row[0] = Field::Text("SOMEBODY_ELSE".into());
        row[at] = value;
        row
    };
    for at in 0..12 {
        assert!(
            hyperv_firewall::rule(&row(at, odd.clone())).is_err(),
            "{at}"
        );
    }
    // An empty rule reads as one that lets everything out first.
    let wanted = plan('a', &remote());
    let mut seen = seen();
    seen.rules
        .push(hyperv_firewall::rule(&row(1, Field::Null)).unwrap());
    assert_eq!(judge(&seen, &wanted), Verdict::Overruled);
}

// The log names each way forwarded DNS can be left open, apart from the
// others, and the check's answer beside it is the one it gave before.
#[test]
fn each_verdict_on_forwarded_dns_is_named_apart() {
    let verdicts = [
        Verdict::Changed,
        Verdict::FirewallOff(VmFirewall::Wsl),
        Verdict::FirewallOff(VmFirewall::Other),
        Verdict::LocalRulesIgnored,
        Verdict::Overruled,
    ];
    let mut named = Vec::new();
    for verdict in verdicts {
        let (verified, why) = forwarded_answer(Ok(verdict));
        assert_eq!(verified, Verified::No, "{verdict:?}");
        let why = why.unwrap();
        assert!(
            why.starts_with("forwarded DNS: ") && why.len() > 20,
            "{why}"
        );
        named.push(why);
    }
    named.sort_unstable();
    named.dedup();
    assert_eq!(named.len(), verdicts.len());
    assert_eq!(
        forwarded_answer(Ok(Verdict::InEffect)),
        (Verified::Yes, None)
    );
    let (verified, why) = forwarded_answer(Err(Error::NotFound));
    let not_found = Some("forwarded DNS: not found");
    assert_eq!((verified, why.as_deref()), (Verified::No, not_found));
    let (verified, why) = forwarded_answer(Err(Error::TimedOut));
    let timed_out = Some("forwarded DNS: could not be read: timed out");
    assert_eq!((verified, why.as_deref()), (Verified::Unknown, timed_out));
}
