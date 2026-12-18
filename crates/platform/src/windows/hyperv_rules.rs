//! Full mode's DNS block for what Windows forwards for a virtual machine or
//! a container, such as WSL's: Hyper-V firewall rules. The filtering platform
//! sees those packets only where they are forwarded, without their ports.
//!
//! - **What they block**: TCP and UDP from any VM creator to ports 53 and
//!   853 of every address a route more specific than full mode's halves
//!   takes by an interface that is not let through ([`blocked`]), as the
//!   filters do for this machine. This machine's own addresses are left out:
//!   DNS to them is answered here, under the filters.
//! - **Ours** are the rules named [`rule_name`], two per generation. A new
//!   list is written under the other generation before the old one is
//!   deleted, so there is no moment without one. The rules are stored, so
//!   they outlive a crash and a restart: unblocking deletes them by name,
//!   whoever's process made them, and the service unblocks at start-up.
//! - **In effect** only when every VM creator's firewall is on, local rules
//!   are applied, our rules read back exactly, and no allow rule of anyone
//!   else is evaluated before them for DNS ([`judge`]).
//! - **Not there** before Windows 11 version 22H2 (build 22621).

use std::net::IpAddr;

use super::dns_https::Route;
use crate::{DNS_PORTS, DnsBlock, VmFirewall};

/// Where the firewall's classes are.
pub(super) const NAMESPACE: &str = r"root\StandardCimv2";
/// A Hyper-V firewall rule.
pub(super) const RULE_CLASS: &str = "MSFT_NetFirewallHyperVRule";
/// A VM creator's firewall settings.
pub(super) const SETTING_CLASS: &str = "MSFT_NetFirewallHyperVVMSetting";
/// A VM creator's firewall settings for one network profile.
pub(super) const PROFILE_CLASS: &str = "MSFT_NetFirewallHyperVProfile";
/// The first Windows build that applies Hyper-V firewall rules.
pub(super) const FIRST_BUILD: u32 = 22621;
/// The VM creator that stands for every one.
pub(super) const ALL_CREATORS: &str = "{00000000-0000-0000-0000-000000000000}";
/// WSL's VM creator, as Microsoft documents it.
pub(super) const WSL: &str = "{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}";

/// The start of our rules' names. Never change it: it tells the product's
/// rules from everybody else's, in every version.
#[cfg_attr(
    all(feature = "fake", not(test)),
    allow(dead_code, reason = "tests use their own")
)]
pub(super) const PRODUCT_PREFIX: &str = "{6F3B1C2A-7E4D-4B19-9C55-0D1E2F3A4B0A}";
/// The start of the rules tests write instead.
#[cfg(any(test, feature = "fake"))]
pub(super) const TEST_PREFIX: &str = "{D3C2B1A0-9F8E-4D7C-B6A5-948372615E0A}";
/// The start this build uses.
#[cfg(not(any(test, feature = "fake")))]
pub(super) const PREFIX: &str = PRODUCT_PREFIX;
#[cfg(any(test, feature = "fake"))]
pub(super) const PREFIX: &str = TEST_PREFIX;

/// "Outbound", "Block", "Enabled" and "Disabled", as the classes number them.
const OUTBOUND: u32 = 2;
const ALLOW: u32 = 2;
const BLOCK: u32 = 4;
const ENABLED: u32 = 1;
const DISABLED: u32 = 0;
/// Our rules' priority. Lower is evaluated first, so an allow rule at 0 or 1
/// comes before or with them.
pub(super) const PRIORITY: u32 = 1;
/// Windows' own rules that apply to constrained interfaces alone, which
/// report any other as `ConstrainedInterfaceNotApplicable`: not counted.
pub(super) const CONSTRAINED: [&str; 2] = [
    "MPSSVC_CONSTRAINED_INTERFACE_RULE_OUTBOUND_ALLOW",
    "MPSSVC_CONSTRAINED_INTERFACE_RULE_INBOUND_ALLOW",
];
/// The protocols, by the names the class takes.
const PROTOCOLS: [&str; 2] = ["TCP", "UDP"];

/// The name of our rule of `generation` for `protocol`.
pub(super) fn rule_name(generation: char, protocol: &str) -> String {
    format!("{PREFIX}-{generation}-{}", protocol.to_ascii_lowercase())
}

/// Whether the rule named `name` is ours.
pub(super) fn is_ours(name: &str) -> bool {
    name.starts_with(PREFIX)
}

/// A Hyper-V firewall rule, as far as it is written or read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Rule {
    pub(super) name: String,
    pub(super) enabled: u32,
    pub(super) direction: u32,
    pub(super) action: u32,
    pub(super) priority: u32,
    pub(super) creator: String,
    pub(super) protocol: String,
    pub(super) local_addresses: Vec<String>,
    pub(super) local_ports: Vec<String>,
    pub(super) remote_addresses: Vec<String>,
    pub(super) remote_ports: Vec<String>,
    /// A bitmask of network profiles, or 0 for all.
    pub(super) profiles: u32,
}

/// Our rules of `generation` that block DNS to `remote`, or none when there
/// is nothing to block: a rule without addresses would take every one.
pub(super) fn plan(generation: char, remote: &[String]) -> Vec<Rule> {
    if remote.is_empty() {
        return Vec::new();
    }
    let rule = |protocol: &str| Rule {
        name: rule_name(generation, protocol),
        enabled: ENABLED,
        direction: OUTBOUND,
        action: BLOCK,
        priority: PRIORITY,
        creator: ALL_CREATORS.to_string(),
        protocol: protocol.to_string(),
        local_addresses: Vec::new(),
        local_ports: Vec::new(),
        remote_addresses: remote.to_vec(),
        remote_ports: DNS_PORTS.map(|port| port.to_string()).to_vec(),
        profiles: 0,
    };
    PROTOCOLS.map(rule).to_vec()
}

/// An address range, both ends included, as a number of 128 bits with the
/// family beside it.
type Span = (bool, u128, u128);

fn number(ip: IpAddr) -> (bool, u128) {
    match ip {
        IpAddr::V4(ip) => (false, u128::from(ip.to_bits())),
        IpAddr::V6(ip) => (true, ip.to_bits()),
    }
}

fn address(v6: bool, number: u128) -> IpAddr {
    match v6 {
        // The number came from an IPv4 address.
        false => IpAddr::from(std::net::Ipv4Addr::from_bits(number as u32)),
        true => IpAddr::from(std::net::Ipv6Addr::from_bits(number)),
    }
}

fn span(route: &Route) -> Span {
    let (v6, base) = number(route.network);
    let bits = if v6 { 128 } else { 32 };
    let host = u32::from(bits - route.prefix_len.min(bits));
    let size = 1u128.checked_shl(host).map_or(u128::MAX, |one| one - 1);
    let low = base & !size;
    (v6, low, low | size)
}

/// The addresses to block, as the class takes them: every one a route more
/// specific than the halves takes by an interface not in `free`, but loopback
/// and `host`'s.
pub(super) fn blocked(routes: &[Route], free: &[u64], host: &[IpAddr]) -> Vec<String> {
    let around = |route: &&Route| {
        route.prefix_len > 1 && !free.contains(&route.interface) && !route.network.is_loopback()
    };
    let mut spans: Vec<Span> = routes.iter().filter(around).map(span).collect();
    spans.sort_unstable();
    let mut merged: Vec<Span> = Vec::new();
    for one in spans {
        match merged.last_mut() {
            Some(last) if last.0 == one.0 && one.1 <= last.2.saturating_add(1) => {
                last.2 = last.2.max(one.2);
            }
            _ => merged.push(one),
        }
    }
    let mut holes: Vec<(bool, u128)> = host.iter().map(|ip| number(*ip)).collect();
    holes.sort_unstable();
    let mut cut = Vec::new();
    for (v6, mut low, high) in merged {
        for (family, hole) in &holes {
            if *family != v6 || *hole < low || *hole > high {
                continue;
            }
            if *hole > low {
                cut.push((v6, low, hole - 1));
            }
            if *hole == high {
                low = high.saturating_add(1);
                break;
            }
            low = hole + 1;
        }
        if low <= high {
            cut.push((v6, low, high));
        }
    }
    cut.into_iter().map(text).collect()
}

fn text((v6, low, high): Span) -> String {
    match low == high {
        true => address(v6, low).to_string(),
        false => format!("{}-{}", address(v6, low), address(v6, high)),
    }
}

/// `entry` of an address list as a range, if it is one this reads: an
/// address, `low-high` or `address/length`.
fn parse_span(entry: &str) -> Option<Span> {
    let entry = entry.trim();
    if let Some((low, high)) = entry.split_once('-') {
        let (v6, low) = number(low.trim().parse().ok()?);
        let (other, high) = number(high.trim().parse().ok()?);
        return (v6 == other && low <= high).then_some((v6, low, high));
    }
    if let Some((network, length)) = entry.split_once('/') {
        let route = Route {
            network: network.parse().ok()?,
            prefix_len: length.parse().ok()?,
            interface: 0,
        };
        return Some(span(&route));
    }
    let (v6, one) = number(entry.parse().ok()?);
    Some((v6, one, one))
}

/// A port list's ranges, or `None` for any port or one this does not read.
fn ports(list: &[String]) -> Option<Vec<(u16, u16)>> {
    let mut all = Vec::new();
    for entry in list {
        let entry = entry.trim();
        let range = match entry.split_once('-') {
            Some((low, high)) => (low.trim().parse().ok()?, high.trim().parse().ok()?),
            None => {
                let one = entry.parse().ok()?;
                (one, one)
            }
        };
        all.push(range);
    }
    (!all.is_empty()).then_some(all)
}

/// A rule without its addresses and ports, then those as ranges in order.
type Normal = (Rule, Vec<Span>, Vec<(u16, u16)>);

/// `rule` in the form in which equal ones are the same.
fn normal(rule: &Rule) -> Option<Normal> {
    let mut spans: Vec<Span> = rule
        .remote_addresses
        .iter()
        .map(|one| parse_span(one))
        .collect::<Option<_>>()?;
    spans.sort_unstable();
    let mut ports = ports(&rule.remote_ports)?;
    ports.sort_unstable();
    let mut rest = rule.clone();
    rest.remote_addresses.clear();
    rest.remote_ports.clear();
    rest.protocol = rest.protocol.to_ascii_uppercase();
    // Windows may say "Any" where nothing was set.
    let is_any = |one: &String| one.eq_ignore_ascii_case("any") || one == "*";
    rest.local_addresses.retain(|one| !is_any(one));
    rest.local_ports.retain(|one| !is_any(one));
    rest.creator = match rest.creator.to_ascii_uppercase() {
        creator if creator.is_empty() || creator == "ANY" => ALL_CREATORS.to_string(),
        creator => creator,
    };
    Some((rest, spans, ports))
}

/// A VM creator's firewall setting, for all profiles or one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Setting {
    pub(super) creator: String,
    pub(super) enabled: u32,
    /// For a profile's: whether local rules are applied.
    pub(super) local_rules: Option<u32>,
}

/// What the Hyper-V firewall has in effect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Seen {
    pub(super) rules: Vec<Rule>,
    pub(super) settings: Vec<Setting>,
}

/// Whether forwarded DNS is blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verdict {
    InEffect,
    /// Our rules are not exactly the ones wanted.
    Changed,
    /// A VM creator's firewall is off: WSL's, or another's.
    FirewallOff(VmFirewall),
    /// Policy applies no local rules, ours included.
    LocalRulesIgnored,
    /// Another rule lets DNS out first.
    Overruled,
}

impl Verdict {
    /// Why forwarded DNS is not blocked, for the log; empty when it is.
    pub(super) fn why_not(self) -> &'static str {
        match self {
            Self::InEffect => "",
            Self::Changed => "the Hyper-V firewall rules are not the ones wanted",
            Self::FirewallOff(VmFirewall::Wsl) => "WSL's Hyper-V firewall is off",
            Self::FirewallOff(VmFirewall::Other) => "another program's Hyper-V firewall is off",
            Self::LocalRulesIgnored => "policy applies no local Hyper-V firewall rules",
            Self::Overruled => "another Hyper-V firewall rule lets DNS out first",
        }
    }
}

/// Whose firewall is off, if a VM creator's is: WSL's before another's.
pub(super) fn firewall_off(seen: &Seen) -> Option<VmFirewall> {
    let off = |one: &&Setting| one.enabled == DISABLED;
    let mut off = seen.settings.iter().filter(off).peekable();
    off.peek()?;
    let wsl = off.any(|one| one.creator.eq_ignore_ascii_case(WSL));
    Some(if wsl {
        VmFirewall::Wsl
    } else {
        VmFirewall::Other
    })
}

/// What `dns_block_possible` answers: `seen` is the Hyper-V firewall, if
/// Windows has one, and `https` the answer for servers asked over HTTPS.
pub(super) fn possible(seen: Option<&Seen>, https: DnsBlock) -> DnsBlock {
    if let Some(kind) = seen.and_then(firewall_off) {
        return DnsBlock::VmFirewallOff(kind);
    }
    match (https, seen) {
        (DnsBlock::Possible, None) => DnsBlock::ForwardedNotBlocked,
        (answer, _) => answer,
    }
}

/// The generation of rules to write, given the names of the rules there,
/// and whether ours of it must go first: both are there when a run died
/// between writing one and removing the other.
pub(super) fn next_generation(names: &[String]) -> (char, bool) {
    let has = |generation: char| {
        let infix = format!("}}-{generation}-");
        names
            .iter()
            .any(|name| is_ours(name) && name.contains(&infix))
    };
    match (has('a'), has('b')) {
        (false, _) => ('a', false),
        (true, false) => ('b', false),
        (true, true) => ('a', true),
    }
}

/// Whether `seen` blocks forwarded DNS as `wanted` does.
pub(super) fn judge(seen: &Seen, wanted: &[Rule]) -> Verdict {
    if let Some(kind) = firewall_off(seen) {
        return Verdict::FirewallOff(kind);
    }
    if seen
        .settings
        .iter()
        .any(|one| one.local_rules == Some(DISABLED))
    {
        return Verdict::LocalRulesIgnored;
    }
    let ours: Vec<&Rule> = seen.rules.iter().filter(|one| is_ours(&one.name)).collect();
    let mut found: Vec<_> = ours.iter().map(|one| normal(one)).collect();
    let mut wanted: Vec<_> = wanted.iter().map(normal).collect();
    found.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
    wanted.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
    if found != wanted || wanted.iter().any(Option::is_none) {
        return Verdict::Changed;
    }
    let blocked: Vec<Span> = wanted
        .iter()
        .flatten()
        .flat_map(|one| one.1.clone())
        .collect();
    let counted = |one: &&Rule| !is_ours(&one.name) && !CONSTRAINED.contains(&one.name.as_str());
    let theirs = seen.rules.iter().filter(counted);
    if theirs.into_iter().any(|one| lets_dns_out(one, &blocked)) {
        return Verdict::Overruled;
    }
    Verdict::InEffect
}

/// Whether `rule`, of somebody else's, could let DNS to `blocked` out before
/// ours are evaluated. What this does not read is taken to match.
fn lets_dns_out(rule: &Rule, blocked: &[Span]) -> bool {
    // As read: 0 is a priority of its own, before ours.
    let is_first = rule.priority <= PRIORITY;
    let is_allow = rule.enabled == ENABLED && rule.direction == OUTBOUND && rule.action == ALLOW;
    let protocol = rule.protocol.trim().to_ascii_uppercase();
    let protocol = match protocol.as_str() {
        "" | "ANY" | "TCP" | "UDP" | "6" | "17" => true,
        "ICMPV4" | "ICMPV6" => false,
        number => number.parse::<u8>().is_err(),
    };
    let any =
        |list: &[String]| list.is_empty() || list.iter().any(|one| one.eq_ignore_ascii_case("any"));
    let port = any(&rule.remote_ports)
        || ports(&rule.remote_ports).is_none_or(|ranges| {
            ranges
                .iter()
                .any(|(low, high)| DNS_PORTS.iter().any(|port| (low..=high).contains(&port)))
        });
    let overlaps = |(v6, low, high): Span| {
        blocked
            .iter()
            .any(|one| one.0 == v6 && one.1 <= high && low <= one.2)
    };
    let address = any(&rule.remote_addresses)
        || rule
            .remote_addresses
            .iter()
            .any(|one| parse_span(one).is_none_or(overlaps));
    is_first && is_allow && protocol && port && address
}
