//! Split-tunnel routes and the rule for which ones the service accepts.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::state::TunnelMode;

/// The widest route the service will apply. Anything wider (a smaller prefix
/// length) is refused, which rules out a default route and the usual ways of
/// splitting one in two.
///
/// This guards against mistakes. It does not bound how much traffic a long
/// list of routes can capture in total.
pub const MIN_PREFIX_LEN: u8 = 8;

/// The most subnets, and the most DNS domains, one route set may hold.
pub const MAX_ROUTES: usize = 256;

/// Ranges that are never a real destination behind a VPN: "this network",
/// loopback, link-local, multicast, and the reserved block that includes
/// broadcast. A route that touches any of them is refused.
const RESERVED: [(Ipv4Addr, u8); 5] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// An IPv4 network in CIDR form, such as `10.19.0.0/16`.
///
/// The address is always the network address: host bits are zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Ipv4Net {
    addr: Ipv4Addr,
    prefix_len: u8,
}

/// Why a string is not a valid [`Ipv4Net`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetParseError {
    /// Not of the form `a.b.c.d/len`.
    Malformed,
    /// The prefix length is greater than 32.
    PrefixTooLong,
    /// Bits are set beyond the prefix, as in `10.0.0.1/8`.
    HostBitsSet,
}

impl fmt::Display for NetParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "expected a network like 10.0.0.0/8",
            Self::PrefixTooLong => "prefix length must be 32 or less",
            Self::HostBitsSet => "address has bits set beyond the prefix",
        })
    }
}

impl std::error::Error for NetParseError {}

impl Ipv4Net {
    /// Creates a network, refusing an address with host bits set.
    pub fn new(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, NetParseError> {
        if prefix_len > 32 {
            return Err(NetParseError::PrefixTooLong);
        }
        if u32::from(addr) & !Self::mask(prefix_len) != 0 {
            return Err(NetParseError::HostBitsSet);
        }
        Ok(Self { addr, prefix_len })
    }

    fn mask(prefix_len: u8) -> u32 {
        match prefix_len {
            0 => 0,
            n => u32::MAX << (32 - u32::from(n)),
        }
    }

    /// The network address.
    pub fn addr(&self) -> Ipv4Addr {
        self.addr
    }

    /// The prefix length, 0 to 32.
    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Whether `ip` lies inside this network.
    pub fn contains_addr(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & Self::mask(self.prefix_len) == u32::from(self.addr)
    }

    /// The last address inside this network.
    pub fn last(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) | !Self::mask(self.prefix_len))
    }

    /// Whether `other` lies entirely inside this network.
    pub fn contains(&self, other: &Ipv4Net) -> bool {
        self.prefix_len <= other.prefix_len && self.contains_addr(other.addr)
    }

    /// Whether this network overlaps a range that is never a real
    /// destination: "this network", loopback, link-local, multicast, and the
    /// reserved block that includes broadcast.
    ///
    /// Routes and gateway addresses are both checked against this one list.
    pub fn is_reserved(&self) -> bool {
        RESERVED.iter().any(|&(addr, prefix_len)| {
            let reserved = Ipv4Net { addr, prefix_len };
            reserved.contains(self) || self.contains(&reserved)
        })
    }
}

impl FromStr for Ipv4Net {
    type Err = NetParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, len) = s.split_once('/').ok_or(NetParseError::Malformed)?;
        let addr: Ipv4Addr = addr.parse().map_err(|_| NetParseError::Malformed)?;
        // Digits only, and no leading zero: `u8::from_str` alone would accept
        // `+8` and `08`, giving one network several spellings.
        let canonical = !len.is_empty()
            && len.bytes().all(|b| b.is_ascii_digit())
            && (len == "0" || !len.starts_with('0'));
        if !canonical {
            return Err(NetParseError::Malformed);
        }
        let len: u8 = len.parse().map_err(|_| NetParseError::PrefixTooLong)?;
        Self::new(addr, len)
    }
}

impl TryFrom<String> for Ipv4Net {
    type Error = NetParseError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<Ipv4Net> for String {
    fn from(net: Ipv4Net) -> Self {
        net.to_string()
    }
}

impl fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

/// What the user chose to send through the tunnel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
pub struct RouteSet {
    /// Subnets routed through the tunnel.
    #[cfg_attr(test, ts(type = "Array<string>"))]
    pub subnets: Vec<Ipv4Net>,
    /// DNS domains resolved through the tunnel, such as `dept.ubc.ca`.
    #[serde(default)]
    pub dns_domains: Vec<String>,
}

/// Why the service refuses a [`RouteSet`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteError {
    /// No subnets were chosen, so there is nothing to tunnel.
    NoSubnets,
    /// The route is wider than [`MIN_PREFIX_LEN`] allows.
    TooWide(Ipv4Net),
    /// The policy has an allow-list and the route is outside it.
    NotAllowed(Ipv4Net),
    /// The route touches a loopback, link-local, multicast or reserved range.
    Reserved(Ipv4Net),
    /// There are more than [`MAX_ROUTES`] subnets or DNS domains.
    TooMany,
    /// The DNS domain is not a plain host name.
    BadDomain(String),
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSubnets => f.write_str("no subnets were chosen"),
            Self::TooWide(net) => write!(f, "{net} is wider than /{MIN_PREFIX_LEN}"),
            Self::NotAllowed(net) => write!(f, "{net} is outside the allowed routes"),
            Self::Reserved(net) => write!(f, "{net} is a reserved range"),
            Self::TooMany => write!(f, "more than {MAX_ROUTES} routes or domains"),
            Self::BadDomain(d) => write!(f, "{d:?} is not a valid DNS domain"),
        }
    }
}

impl std::error::Error for RouteError {}

impl RouteSet {
    /// Whether these are the same routes as `subnets` and `dns_domains`,
    /// as sets: in any order, with duplicates counted once. A tunnel that
    /// carries those carries these.
    pub fn is_carried_by(&self, subnets: &[Ipv4Net], dns_domains: &[String]) -> bool {
        use std::collections::HashSet;
        let set = |nets: &[Ipv4Net]| nets.iter().copied().collect::<HashSet<_>>();
        let names = |names: &[String]| names.iter().cloned().collect::<HashSet<_>>();
        set(&self.subnets) == set(subnets) && names(&self.dns_domains) == names(dns_domains)
    }

    /// Applies the service's acceptance rule.
    ///
    /// Every subnet must be no wider than [`MIN_PREFIX_LEN`], touch no
    /// reserved range and, when the policy has an allow-list, lie inside one
    /// of its entries. The whole set is refused if any part is.
    ///
    /// Duplicate and overlapping subnets are accepted; applying them is the
    /// same as applying their union.
    pub fn check(&self, allow_list: Option<&[Ipv4Net]>) -> Result<(), RouteError> {
        self.check_in(TunnelMode::Split, allow_list)
    }

    /// The acceptance rule for a connection in `mode`: as [`Self::check`],
    /// except that full tunnel may have no subnets, since it carries all
    /// traffic. Every subnet and domain there is is checked all the same,
    /// and split tunnel with none is refused with [`RouteError::NoSubnets`].
    pub fn check_in(
        &self,
        mode: TunnelMode,
        allow_list: Option<&[Ipv4Net]>,
    ) -> Result<(), RouteError> {
        if self.subnets.is_empty() && mode == TunnelMode::Split {
            return Err(RouteError::NoSubnets);
        }
        if self.subnets.len() > MAX_ROUTES || self.dns_domains.len() > MAX_ROUTES {
            return Err(RouteError::TooMany);
        }
        for net in &self.subnets {
            if net.prefix_len() < MIN_PREFIX_LEN {
                return Err(RouteError::TooWide(*net));
            }
            if net.is_reserved() {
                return Err(RouteError::Reserved(*net));
            }
            if let Some(allowed) = allow_list
                && !allowed.iter().any(|a| a.contains(net))
            {
                return Err(RouteError::NotAllowed(*net));
            }
        }
        match self.dns_domains.iter().find(|d| !is_valid_domain(d)) {
            Some(bad) => Err(RouteError::BadDomain(bad.clone())),
            None => Ok(()),
        }
    }
}

/// The networks a machine was already on when a connection started, as the
/// platform captured them before the tunnel existed.
#[derive(Debug, Clone, Copy)]
pub struct LocalNetworks<'a> {
    /// The machine's own addresses on every interface but the tunnel.
    pub own_addresses: &'a [Ipv4Addr],
    /// The networks those interfaces reach directly, with no router between.
    pub on_link: &'a [Ipv4Net],
    /// The router of the physical network, when it has one.
    pub next_hop: Option<Ipv4Addr>,
    /// The DNS servers the machine uses without the tunnel, or `None` when
    /// they are not known.
    pub dns_servers: Option<&'a [Ipv4Addr]>,
}

impl LocalNetworks<'_> {
    /// Whether `subnet` is inside a network the machine is directly on and
    /// narrower than it, so that its route takes part of that network.
    pub fn strictly_hold(&self, subnet: &Ipv4Net) -> bool {
        let mut nets = self.on_link.iter();
        nets.any(|net| net != subnet && net.contains(subnet))
    }
}

/// Why a connection cannot be set up on the network the machine is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalConflict {
    /// The gateway's address is one of this machine's own.
    GatewayIsOwnAddress(Ipv4Addr),
    /// The route is a network the machine is directly on.
    IsLocalNetwork(Ipv4Net),
    /// The DNS server the gateway assigned (first) is in a network the
    /// machine is directly on (second).
    InsideLocalNetwork(Ipv4Net, Ipv4Net),
    /// The route would capture the physical network's router.
    HoldsRouter(Ipv4Net, Ipv4Addr),
    /// The route is inside a local network and holds an address of this
    /// machine's.
    HoldsOwnAddress(Ipv4Net, Ipv4Addr),
    /// The route is inside a local network and holds the gateway's address.
    HoldsGateway(Ipv4Net, Ipv4Addr),
    /// The route is inside a local network and holds a DNS server the
    /// machine uses.
    HoldsDnsServer(Ipv4Net, Ipv4Addr),
    /// The route is inside a local network, and which DNS servers the
    /// machine uses there is not known.
    DnsServersUnknown(Ipv4Net),
    /// The route is the gateway's own address, which is routed through the
    /// physical network, never the tunnel.
    IsGateway(Ipv4Net),
    /// Every address of the route is in a network the machine is directly
    /// on, or is the gateway: the more specific local routes would take all
    /// of it, so the tunnel would carry none of it, and that could not be
    /// checked.
    CoveredByLocalNetworks(Ipv4Net),
}

impl fmt::Display for LocalConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GatewayIsOwnAddress(addr) => {
                write!(f, "the gateway address {addr} is this computer's own")
            }
            Self::IsLocalNetwork(net) => {
                write!(f, "{net} is a network this computer is on")
            }
            Self::InsideLocalNetwork(net, local) => {
                write!(f, "{net} is part of {local}, a network this computer is on")
            }
            Self::HoldsRouter(net, router) => {
                write!(f, "{net} contains {router}, the router of this network")
            }
            Self::HoldsOwnAddress(net, own) => {
                write!(f, "{net} contains {own}, this computer's own address")
            }
            Self::HoldsGateway(net, gateway) => write!(
                f,
                "{net} is part of a network this computer is on and contains {gateway}, the gateway"
            ),
            Self::HoldsDnsServer(net, server) => {
                write!(f, "{net} contains {server}, a DNS server of this network")
            }
            Self::DnsServersUnknown(net) => write!(
                f,
                "{net} is part of a network this computer is on, and which DNS servers this \
                 computer uses could not be found"
            ),
            Self::IsGateway(net) => {
                write!(f, "{net} is the gateway itself, which cannot be tunnelled")
            }
            Self::CoveredByLocalNetworks(net) => write!(
                f,
                "all of {net} is in networks this computer is on, so none of it would go through the tunnel"
            ),
        }
    }
}

impl std::error::Error for LocalConflict {}

/// Checks the subnets the user chose against the network the machine is on.
/// The rule is the same on every OS; only how `local` is learned differs.
///
/// A route is judged by what it takes from the machine, not by where it lies.
/// The longest prefix wins, so a subnet takes every address it holds, but
/// those a local network inside it holds too. It is refused when:
///
/// - it takes the router: the route to the gateway goes through it;
/// - it is part of a local network, and takes something the machine reaches
///   directly there: an address of its own, the gateway, or a DNS server it
///   uses (or which those are is not known);
/// - it equals a local network: two routes of one length lead different
///   ways, and which one wins is not ours to say;
/// - it takes nothing: local networks and the gateway's own route leave none
///   of it to the tunnel ([`probe_address`]), so it could not be checked;
/// - it is the gateway's address alone, which has a host route of its own.
///
/// Everything else is accepted, whether it is inside a local network, around
/// one, or apart from them all. Inside one, neighbours with addresses in the
/// subnet cannot be reached while connected; the rest of the network stays
/// direct, which is checked once the route is there.
///
/// Outside every local network a subnet may take a DNS server the machine
/// uses, as it always could: a campus range that holds the campus's public
/// resolvers is an ordinary choice, and they answer through the tunnel as
/// well. The gateway has a route of its own there.
///
/// A DHCP server is not looked at: none is learned. A renewal sent to one
/// the subnet takes gets no answer; a client then asks by broadcast, which no
/// route of ours takes, before its lease ends (RFC 2131, 4.4.5).
pub fn check_against_local(
    subnets: &[Ipv4Net],
    gateway: Ipv4Addr,
    local: &LocalNetworks,
) -> Result<(), LocalConflict> {
    if local.own_addresses.contains(&gateway) {
        return Err(LocalConflict::GatewayIsOwnAddress(gateway));
    }
    for subnet in subnets {
        // Longest prefix wins: the subnet takes an address it holds unless a
        // local network inside it, and so more specific, holds it too.
        let takes = |addr: Ipv4Addr| {
            let mut inside = local.on_link.iter().filter(|net| subnet.contains(net));
            subnet.contains_addr(addr) && !inside.any(|net| net.contains_addr(addr))
        };
        let taken = |addrs: &[Ipv4Addr]| addrs.iter().copied().find(|addr| takes(*addr));
        if subnet.prefix_len() == 32 && subnet.addr() == gateway {
            return Err(LocalConflict::IsGateway(*subnet));
        }
        if local.on_link.contains(subnet) {
            return Err(LocalConflict::IsLocalNetwork(*subnet));
        }
        let inside = local.strictly_hold(subnet);
        if let Some(router) = local.next_hop
            && takes(router)
        {
            return Err(LocalConflict::HoldsRouter(*subnet, router));
        }
        if inside {
            if let Some(own) = taken(local.own_addresses) {
                return Err(LocalConflict::HoldsOwnAddress(*subnet, own));
            }
            if takes(gateway) {
                return Err(LocalConflict::HoldsGateway(*subnet, gateway));
            }
            let Some(servers) = local.dns_servers else {
                return Err(LocalConflict::DnsServersUnknown(*subnet));
            };
            if let Some(server) = taken(servers) {
                return Err(LocalConflict::HoldsDnsServer(*subnet, server));
            }
        }
        // Several local networks, none wider than the subnet, may still
        // cover all of it between them.
        if probe_address(subnet, local.on_link, &[gateway], &[]).is_none() {
            return Err(LocalConflict::CoveredByLocalNetworks(*subnet));
        }
    }
    Ok(())
}

/// Checks the host routes to the DNS servers the gateway assigned. Beyond
/// [`check_against_local`], none may be in a network the machine is directly
/// on: the user did not choose them, so the gateway must not be able to take
/// a neighbour's address into the tunnel.
pub fn check_assigned_servers(
    servers: &[Ipv4Net],
    gateway: Ipv4Addr,
    local: &LocalNetworks,
) -> Result<(), LocalConflict> {
    for server in servers {
        if let Some(net) = local.on_link.iter().find(|net| net.contains(server)) {
            return Err(LocalConflict::InsideLocalNetwork(*server, *net));
        }
    }
    check_against_local(servers, gateway, local)
}

/// An address inside `subnet` that shows whether the route for `subnet` is
/// the one the operating system uses, or `None` when there is none.
///
/// A route is tested by asking which way one address inside it goes. The
/// address must be one the route itself decides:
///
/// - **Never in one of `local`,** the networks the machine is directly on,
///   that lies inside the subnet. Its route is more specific, so an address
///   in it goes to the local network whatever the subnet's route says. A
///   network that holds the whole subnet decides nothing inside it but its
///   own first and last address, where an OS keeps routes for broadcasts;
///   those two are never taken.
/// - **Never one of `never`,** such as the gateway, which has a host route
///   of its own through the physical network.
/// - **Rather not one of `rather_not`,** such as the DNS servers, whose host
///   routes go through the tunnel whatever the subnet's route says. One of
///   them is taken only when nothing else is left.
///
/// The first address after the network's own is preferred, then the next
/// ones, then the network's own address.
pub fn probe_address(
    subnet: &Ipv4Net,
    local: &[Ipv4Net],
    never: &[Ipv4Addr],
    rather_not: &[Ipv4Addr],
) -> Option<Ipv4Addr> {
    let inside = || local.iter().filter(|net| subnet.contains(net));
    // A network of one or two addresses has none for broadcasts.
    let broadcast = |addr: Ipv4Addr| {
        let around = |net: &&Ipv4Net| net.contains(subnet) && net.prefix_len() < 31;
        let mut around = local.iter().filter(around);
        around.any(|net| addr == net.addr() || addr == net.last())
    };
    let usable = |addr: Ipv4Addr| {
        subnet.contains_addr(addr)
            && !never.contains(&addr)
            && !inside().any(|net| net.contains_addr(addr))
            && !broadcast(addr)
    };
    let first = |avoid: &[Ipv4Addr]| {
        let start = u32::from(subnet.addr());
        let end = u32::from(subnet.last());
        // Every address skipped is one of `avoid` or `never`, or a step
        // over a whole local network, so this ends after a few steps.
        let mut at = start.checked_add(1).filter(|next| *next <= end);
        while let Some(n) = at {
            let addr = Ipv4Addr::from(n);
            // Stepping over a whole network is for speed only: the same
            // address would be found one address at a time, but a `/9`
            // network inside a `/8` subnet is millions of steps.
            if let Some(net) = inside().find(|net| net.contains_addr(addr)) {
                at = u32::from(net.last())
                    .checked_add(1)
                    .filter(|next| *next <= end);
                continue;
            }
            if usable(addr) && !avoid.contains(&addr) {
                return Some(addr);
            }
            at = n.checked_add(1).filter(|next| *next <= end);
        }
        let own = subnet.addr();
        (usable(own) && !avoid.contains(&own)).then_some(own)
    };
    first(rather_not).or_else(|| first(&[]))
}

/// A plain lower-case host name: at least two dot-separated labels of
/// letters, digits and hyphens, the last one not all digits. No wildcard, no
/// trailing dot, no root, and so no IP address.
pub(crate) fn is_valid_domain(domain: &str) -> bool {
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let top_level_ok = domain
        .rsplit('.')
        .next()
        .is_some_and(|top| !top.bytes().all(|b| b.is_ascii_digit()));
    domain.len() <= 253 && domain.contains('.') && domain.split('.').all(label_ok) && top_level_ok
}

#[cfg(test)]
#[path = "routes_worlds.rs"]
mod worlds;

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }

    fn set(subnets: &[&str]) -> RouteSet {
        RouteSet {
            subnets: subnets.iter().map(|s| net(s)).collect(),
            dns_domains: vec![],
        }
    }

    // Routes are the same as sets: order and repeats do not matter, and a
    // missing or extra entry does.
    #[test]
    fn routes_are_compared_as_sets() {
        let carried = [net("10.255.0.0/24"), net("192.0.2.0/24")];
        let domains = ["dept.example.test".to_string()];
        let mut asked = set(&["192.0.2.0/24", "10.255.0.0/24", "192.0.2.0/24"]);
        asked.dns_domains = vec!["dept.example.test".to_string(); 2];
        assert!(asked.is_carried_by(&carried, &domains));
        assert!(!set(&["10.255.0.0/24"]).is_carried_by(&carried, &[]));
        let mut more = set(&["10.255.0.0/24", "192.0.2.0/24", "198.51.100.0/24"]);
        more.dns_domains = domains.to_vec();
        assert!(!more.is_carried_by(&carried, &domains));
        let mut other = set(&["10.255.0.0/24", "192.0.2.0/24"]);
        other.dns_domains = vec!["cs.example.test".to_string()];
        assert!(!other.is_carried_by(&carried, &domains));
        // The same subnets with a domain fewer, or one more, are a change
        // too: dropping a domain is as much the user's choice as adding one.
        let fewer = set(&["10.255.0.0/24", "192.0.2.0/24"]);
        assert!(!fewer.is_carried_by(&carried, &domains));
        let mut more_domains = set(&["10.255.0.0/24", "192.0.2.0/24"]);
        more_domains.dns_domains = vec![domains[0].clone(), "cs.example.test".to_string()];
        assert!(!more_domains.is_carried_by(&carried, &domains));
        // And the same for subnets: one fewer is a change.
        let mut fewer_subnets = set(&["10.255.0.0/24"]);
        fewer_subnets.dns_domains = domains.to_vec();
        assert!(!fewer_subnets.is_carried_by(&carried, &domains));
    }

    #[test]
    fn parses_and_prints_cidr() {
        assert_eq!(net("198.19.0.0/16").to_string(), "198.19.0.0/16");
        assert_eq!(net("10.0.0.0/8").prefix_len(), 8);
    }

    #[test]
    fn refuses_malformed_networks() {
        assert_eq!("10.0.0.0".parse::<Ipv4Net>(), Err(NetParseError::Malformed));
        assert_eq!(
            "10.0.0.0/33".parse::<Ipv4Net>(),
            Err(NetParseError::PrefixTooLong)
        );
        assert_eq!(
            "10.0.0.1/8".parse::<Ipv4Net>(),
            Err(NetParseError::HostBitsSet)
        );
        assert_eq!("::/0".parse::<Ipv4Net>(), Err(NetParseError::Malformed));
        // One network, one spelling.
        for odd in ["10.0.0.0/+8", "10.0.0.0/08", "10.0.0.0/ 8", "10.0.0.0/"] {
            assert_eq!(
                odd.parse::<Ipv4Net>(),
                Err(NetParseError::Malformed),
                "{odd}"
            );
        }
        assert_eq!(
            "10.0.0.0/256".parse::<Ipv4Net>(),
            Err(NetParseError::PrefixTooLong)
        );
        assert!("0.0.0.0/0".parse::<Ipv4Net>().is_ok());
    }

    // Security rule: loopback, link-local, multicast and reserved ranges are
    // never accepted, whether the route is inside one or spans one.
    #[test]
    fn refuses_reserved_ranges() {
        for reserved in [
            "0.0.0.0/8",
            "0.0.0.0/32",
            "127.0.0.0/8",
            "127.0.0.1/32",
            "169.254.0.0/16",
            "169.254.10.0/24",
            "169.0.0.0/8",
            "224.0.0.0/8",
            "239.1.2.0/24",
            "240.0.0.0/8",
            "255.255.255.255/32",
        ] {
            assert_eq!(
                set(&[reserved]).check(None),
                Err(RouteError::Reserved(net(reserved))),
                "{reserved} must be refused"
            );
        }
        // Their neighbours are ordinary addresses.
        assert_eq!(
            set(&["1.0.0.0/8", "126.0.0.0/8", "223.0.0.0/8"]).check(None),
            Ok(())
        );
    }

    #[test]
    fn refuses_too_many_routes_or_domains() {
        let many: Vec<Ipv4Net> = (0..=MAX_ROUTES as u32)
            .map(|i| Ipv4Net::new(Ipv4Addr::from(0x0A00_0000 + (i << 8)), 24).unwrap())
            .collect();
        let over = RouteSet {
            subnets: many.clone(),
            dns_domains: vec![],
        };
        assert_eq!(over.check(None), Err(RouteError::TooMany));
        let at_limit = RouteSet {
            subnets: many[..MAX_ROUTES].to_vec(),
            dns_domains: vec![],
        };
        assert_eq!(at_limit.check(None), Ok(()));

        let domains = RouteSet {
            subnets: vec![net("10.19.0.0/16")],
            dns_domains: (0..=MAX_ROUTES).map(|i| format!("h{i}.ubc.ca")).collect(),
        };
        assert_eq!(domains.check(None), Err(RouteError::TooMany));
    }

    #[test]
    fn duplicates_and_overlaps_are_accepted() {
        assert_eq!(
            set(&["10.19.0.0/16", "10.19.0.0/16", "10.0.0.0/8"]).check(None),
            Ok(())
        );
    }

    #[test]
    fn containment() {
        assert!(net("10.0.0.0/8").contains(&net("10.19.0.0/16")));
        assert!(!net("10.19.0.0/16").contains(&net("10.0.0.0/8")));
        assert!(net("198.19.0.0/16").contains_addr(Ipv4Addr::new(198, 19, 1, 2)));
        assert!(!net("198.19.0.0/16").contains_addr(Ipv4Addr::new(198, 18, 255, 1)));
    }

    #[test]
    fn accepts_ordinary_campus_routes() {
        assert_eq!(set(&["198.19.0.0/16", "10.0.0.0/8"]).check(None), Ok(()));
    }

    // Security rule: a default route, or either half of one, must never be
    // accepted. Removing the width check makes this test fail.
    #[test]
    fn refuses_default_route_and_its_halves() {
        for wide in ["0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "0.0.0.0/7"] {
            assert_eq!(
                set(&[wide]).check(None),
                Err(RouteError::TooWide(net(wide))),
                "{wide} must be refused"
            );
        }
    }

    #[test]
    fn one_bad_route_refuses_the_whole_set() {
        assert_eq!(
            set(&["10.19.0.0/16", "0.0.0.0/0"]).check(None),
            Err(RouteError::TooWide(net("0.0.0.0/0")))
        );
    }

    // Security rule: with an allow-list, nothing outside it is accepted.
    #[test]
    fn allow_list_is_enforced() {
        let allowed = [net("198.19.0.0/16")];
        assert_eq!(set(&["198.19.5.0/24"]).check(Some(&allowed)), Ok(()));
        assert_eq!(
            set(&["10.19.0.0/16"]).check(Some(&allowed)),
            Err(RouteError::NotAllowed(net("10.19.0.0/16")))
        );
        // A route wider than the allowed entry is outside it.
        assert_eq!(
            set(&["198.0.0.0/8"]).check(Some(&allowed)),
            Err(RouteError::NotAllowed(net("198.0.0.0/8")))
        );
    }

    #[test]
    fn refuses_an_empty_set() {
        assert_eq!(set(&[]).check(None), Err(RouteError::NoSubnets));
        let split = TunnelMode::Split;
        assert_eq!(set(&[]).check_in(split, None), Err(RouteError::NoSubnets));
    }

    // Security rule: full tunnel may have no subnets, since it carries all
    // traffic, but whatever else is listed is checked as in split, and the
    // subnets it has are held to the allow-list.
    #[test]
    fn full_tunnel_may_have_no_subnets_and_is_checked_all_the_same() {
        let full = TunnelMode::Full;
        let allowed = [net("198.19.0.0/16")];
        assert_eq!(set(&[]).check_in(full, None), Ok(()));
        assert_eq!(set(&[]).check_in(full, Some(&allowed)), Ok(()));
        let bad = RouteSet {
            subnets: Vec::new(),
            dns_domains: vec!["not a domain".to_string()],
        };
        assert_eq!(
            bad.check_in(full, None),
            Err(RouteError::BadDomain("not a domain".to_string()))
        );
        let many = RouteSet {
            subnets: Vec::new(),
            dns_domains: vec!["campus.example".to_string(); MAX_ROUTES + 1],
        };
        assert_eq!(many.check_in(full, None), Err(RouteError::TooMany));
        assert_eq!(
            set(&["10.19.0.0/16"]).check_in(full, Some(&allowed)),
            Err(RouteError::NotAllowed(net("10.19.0.0/16")))
        );
        assert_eq!(
            set(&["0.0.0.0/0"]).check_in(full, None),
            Err(RouteError::TooWide(net("0.0.0.0/0")))
        );
    }

    #[test]
    fn validates_dns_domains() {
        let with = |d: &str| RouteSet {
            subnets: vec![net("10.19.0.0/16")],
            dns_domains: vec![d.to_string()],
        };
        assert_eq!(with("dept.ubc.ca").check(None), Ok(()));
        assert_eq!(with("xn--bcher-kva.example").check(None), Ok(()));
        for bad in [
            "", "ubc", "*.ubc.ca", "ubc.ca.", "UBC.ca", "a..b", "-a.ca", "a_b.ca", "1.2", "1.2.3.4",
        ] {
            assert_eq!(
                with(bad).check(None),
                Err(RouteError::BadDomain(bad.to_string())),
                "{bad:?} must be refused"
            );
        }
    }

    #[test]
    fn serialises_as_strings() {
        let json = serde_json::to_string(&set(&["10.19.0.0/16"])).unwrap();
        assert_eq!(json, r#"{"subnets":["10.19.0.0/16"],"dns_domains":[]}"#);
        let back: RouteSet = serde_json::from_str(&json).unwrap();
        assert_eq!(back, set(&["10.19.0.0/16"]));
        assert!(serde_json::from_str::<RouteSet>(r#"{"subnets":["10.0.0.1/8"]}"#).is_err());
    }

    /// A home network, 10.0.0.0/24 behind 10.0.0.1, and a bridge.
    fn checked(subnet: &str, gateway: [u8; 4]) -> Result<(), LocalConflict> {
        let local = LocalNetworks {
            own_addresses: &[Ipv4Addr::new(10, 0, 0, 7), Ipv4Addr::new(172, 17, 0, 1)],
            on_link: &[net("10.0.0.0/24"), net("172.17.0.0/16")],
            next_hop: Some(Ipv4Addr::new(10, 0, 0, 1)),
            dns_servers: Some(&[]),
        };
        check_against_local(&[net("192.0.2.0/24"), net(subnet)], gateway.into(), &local)
    }

    const GATEWAY: [u8; 4] = [198, 51, 100, 1];

    // Security rule: a route may not be a network the machine is on, nor take
    // the router or the machine's own address out of one.
    #[test]
    fn refuses_a_route_equal_to_a_local_network() {
        for same in ["10.0.0.0/24", "172.17.0.0/16"] {
            let refused = LocalConflict::IsLocalNetwork(net(same));
            assert_eq!(checked(same, GATEWAY), Err(refused), "{same}");
        }
        // A bridge is a network the machine is on, as much as the physical
        // one: part of it may be taken, but not the machine's address there.
        assert_eq!(checked("172.17.3.0/24", GATEWAY), Ok(()));
        let own = Ipv4Addr::new(172, 17, 0, 1);
        let refused = LocalConflict::HoldsOwnAddress(net("172.17.0.0/24"), own);
        assert_eq!(checked("172.17.0.0/24", GATEWAY), Err(refused));
    }

    /// A public Wi-Fi that is all of 10.0.0.0/8, with a host-only network
    /// and the whole of a smaller network inside it.
    fn wide_wifi() -> LocalNetworks<'static> {
        const OWN: [Ipv4Addr; 2] = [Ipv4Addr::new(10, 1, 2, 3), Ipv4Addr::new(172, 31, 130, 1)];
        const DNS: [Ipv4Addr; 2] = [Ipv4Addr::new(10, 8, 8, 8), Ipv4Addr::new(192, 0, 2, 53)];
        const ON_LINK: [Ipv4Net; 3] = [
            Ipv4Net {
                addr: Ipv4Addr::new(10, 0, 0, 0),
                prefix_len: 8,
            },
            Ipv4Net {
                addr: Ipv4Addr::new(10, 50, 0, 0),
                prefix_len: 24,
            },
            Ipv4Net {
                addr: Ipv4Addr::new(172, 31, 130, 0),
                prefix_len: 24,
            },
        ];
        LocalNetworks {
            own_addresses: &OWN,
            on_link: &ON_LINK,
            next_hop: Some(Ipv4Addr::new(10, 9, 9, 9)),
            dns_servers: Some(&DNS),
        }
    }

    fn on_wifi(subnet: &str, gateway: [u8; 4]) -> Result<(), LocalConflict> {
        check_against_local(&[net(subnet)], gateway.into(), &wide_wifi())
    }

    // The bug: every campus subnet in 10.x was refused on a Wi-Fi that is all
    // of 10.0.0.0/8.
    #[test]
    fn accepts_a_route_narrower_than_the_local_network_it_is_inside() {
        for fine in [
            "10.200.7.0/24",
            "10.200.7.9/32",
            "10.128.0.0/9",
            // Wider than the smaller network it holds, and inside it.
            "10.50.0.0/16",
            "10.50.0.0/25",
            // Holds the broadcast address, and more.
            "10.255.255.0/24",
        ] {
            assert_eq!(on_wifi(fine, GATEWAY), Ok(()), "{fine}");
        }
        assert_eq!(on_wifi("172.31.130.128/25", GATEWAY), Ok(()));
        // Nothing but a broadcast address: nothing the tunnel would carry.
        for edge in ["10.0.0.0/32", "10.255.255.255/32"] {
            let refused = LocalConflict::CoveredByLocalNetworks(net(edge));
            assert_eq!(on_wifi(edge, GATEWAY), Err(refused), "{edge}");
        }
    }

    // Security rule: each thing the machine needs on the local network
    // refuses the subnet that would take it, and it alone.
    #[test]
    fn refuses_a_route_inside_a_local_network_that_holds_what_the_machine_needs() {
        let ip = |text: &str| text.parse::<Ipv4Addr>().unwrap();
        for (text, refused) in [
            (
                "10.0.0.0/8",
                LocalConflict::IsLocalNetwork(net("10.0.0.0/8")),
            ),
            // The whole of a smaller network the machine is on.
            (
                "10.50.0.0/24",
                LocalConflict::IsLocalNetwork(net("10.50.0.0/24")),
            ),
            (
                "10.9.0.0/16",
                LocalConflict::HoldsRouter(net("10.9.0.0/16"), ip("10.9.9.9")),
            ),
            (
                "10.9.9.9/32",
                LocalConflict::HoldsRouter(net("10.9.9.9/32"), ip("10.9.9.9")),
            ),
            (
                "10.1.2.0/24",
                LocalConflict::HoldsOwnAddress(net("10.1.2.0/24"), ip("10.1.2.3")),
            ),
            (
                "172.31.130.0/25",
                LocalConflict::HoldsOwnAddress(net("172.31.130.0/25"), ip("172.31.130.1")),
            ),
            (
                "10.8.8.0/24",
                LocalConflict::HoldsDnsServer(net("10.8.8.0/24"), ip("10.8.8.8")),
            ),
        ] {
            assert_eq!(on_wifi(text, GATEWAY), Err(refused), "{text}");
        }
        let gateway = [10, 77, 0, 1];
        let held = LocalConflict::HoldsGateway(net("10.77.0.0/24"), gateway.into());
        assert_eq!(on_wifi("10.77.0.0/24", gateway), Err(held));
        let alone = LocalConflict::IsGateway(net("10.77.0.1/32"));
        assert_eq!(on_wifi("10.77.0.1/32", gateway), Err(alone));
        // Beside the gateway is fine.
        assert_eq!(on_wifi("10.78.0.0/24", gateway), Ok(()));
        // What a narrower local network inside the subnet holds is not taken.
        let nested = LocalNetworks {
            own_addresses: &[Ipv4Addr::new(10, 1, 2, 3), Ipv4Addr::new(10, 50, 0, 1)],
            next_hop: Some(Ipv4Addr::new(10, 50, 0, 2)),
            dns_servers: Some(&[Ipv4Addr::new(10, 50, 0, 3)]),
            ..wide_wifi()
        };
        let gateway = Ipv4Addr::new(10, 50, 0, 4);
        let around = check_against_local(&[net("10.50.0.0/16")], gateway, &nested);
        assert_eq!(around, Ok(()));
        // Outside every local network, a subnet may hold a DNS server: that
        // is reached through the router, as before this rule.
        assert_eq!(on_wifi("192.0.2.0/24", GATEWAY), Ok(()));
    }

    // Security rule: "could not tell" is not "no DNS server": a subnet inside
    // a local network is refused, and any other is judged as before.
    #[test]
    fn refuses_a_route_inside_a_local_network_when_dns_servers_are_unknown() {
        let local = LocalNetworks {
            dns_servers: None,
            ..wide_wifi()
        };
        let check = |text| check_against_local(&[net(text)], GATEWAY.into(), &local);
        let refused = LocalConflict::DnsServersUnknown(net("10.200.7.0/24"));
        assert_eq!(check("10.200.7.0/24"), Err(refused));
        assert_eq!(check("192.0.2.0/24"), Ok(()));
    }

    // Security rule: a point-to-point link gives nothing up, since both its
    // addresses are needed.
    #[test]
    fn refuses_the_ends_of_a_point_to_point_link() {
        let own = [Ipv4Addr::new(10, 3, 0, 0)];
        let local = LocalNetworks {
            own_addresses: &own,
            on_link: &[net("10.3.0.0/31")],
            next_hop: Some(Ipv4Addr::new(10, 3, 0, 1)),
            dns_servers: Some(&[]),
        };
        let check = |text| check_against_local(&[net(text)], GATEWAY.into(), &local);
        for end in ["10.3.0.0/32", "10.3.0.1/32", "10.3.0.0/31"] {
            assert!(check(end).is_err(), "{end}");
        }
        assert_eq!(check("10.3.0.2/31"), Ok(()));
    }

    // Security rule: the gateway chose its DNS servers, not the user, so it
    // may not take one address of a network the machine is on.
    #[test]
    fn refuses_an_assigned_dns_server_inside_a_local_network() {
        let check =
            |text| check_assigned_servers(&[net(text)], Ipv4Addr::from(GATEWAY), &wide_wifi());
        let refused = LocalConflict::InsideLocalNetwork(net("10.200.7.53/32"), net("10.0.0.0/8"));
        assert_eq!(check("10.200.7.53/32"), Err(refused));
        assert_eq!(check("192.0.2.53/32"), Ok(()));
        // The rules for what the user chose hold too.
        let gateway = LocalConflict::IsGateway(net("198.51.100.1/32"));
        assert_eq!(check("198.51.100.1/32"), Err(gateway));
    }

    // A subnet inside a local network is probed inside itself, outside any
    // network inside it, and never at the wider network's own first or last
    // address, where the OS keeps routes for broadcasts.
    #[test]
    fn a_route_inside_a_local_network_is_probed_inside_itself() {
        let probe = |subnet: &str, local: &[&str]| {
            let local: Vec<_> = local.iter().map(|text| net(text)).collect();
            probe_address(&net(subnet), &local, &[], &[]).map(|addr| addr.to_string())
        };
        let some = |text: &str| Some(text.to_string());
        let wifi = "10.0.0.0/8";
        assert_eq!(probe("10.200.7.0/24", &[wifi]), some("10.200.7.1"));
        assert_eq!(
            probe("10.200.7.0/24", &[wifi, "10.200.7.0/25"]),
            some("10.200.7.128")
        );
        assert_eq!(probe("10.255.255.254/31", &[wifi]), some("10.255.255.254"));
        assert_eq!(probe("10.0.0.0/31", &[wifi]), some("10.0.0.1"));
        assert_eq!(probe("10.0.0.0/32", &[wifi]), None);
        assert_eq!(probe("10.3.0.0/32", &["10.3.0.0/31"]), some("10.3.0.0"));
        // Equal to a local network: the two routes contend.
        assert_eq!(probe(wifi, &[wifi]), None);
    }

    // The local network stays the more specific route, so a campus range that
    // happens to contain a home network must keep working.
    #[test]
    fn accepts_a_route_wider_than_a_local_network_or_apart_from_it() {
        for fine in ["10.0.0.0/8", "10.0.0.0/23", "10.0.1.0/24", "172.16.0.0/12"] {
            assert_eq!(checked(fine, GATEWAY), Ok(()), "{fine}");
        }
        // The gateway may sit on a local network, as long as it is not us.
        assert_eq!(checked("10.19.0.0/16", [10, 0, 0, 9]), Ok(()));
    }

    // Security rule: the route to the gateway goes through the router, so a
    // route that captures the router sends the tunnel into itself.
    #[test]
    fn refuses_a_route_that_holds_a_router_no_local_network_keeps() {
        // A link whose router lies outside the machine's own network, as on
        // some mobile and cloud networks.
        let router = Ipv4Addr::new(100, 64, 0, 1);
        let local = |on_link: &[Ipv4Net]| {
            let own = [Ipv4Addr::new(100, 64, 5, 7)];
            let local = LocalNetworks {
                own_addresses: &own,
                on_link,
                next_hop: Some(router),
                dns_servers: Some(&[]),
            };
            check_against_local(&[net("100.64.0.0/16")], GATEWAY.into(), &local)
        };
        let held = LocalConflict::HoldsRouter(net("100.64.0.0/16"), router);
        assert_eq!(local(&[net("100.64.5.7/32")]), Err(held.clone()));
        assert_eq!(local(&[]), Err(held));
        // A local network that holds the router is more specific than the
        // route, or the route would have been refused as lying inside it.
        assert_eq!(local(&[net("100.64.0.0/24")]), Ok(()));
        // No router at all: nothing to capture.
        let direct = LocalNetworks {
            own_addresses: &[],
            on_link: &[],
            next_hop: None,
            dns_servers: Some(&[]),
        };
        let subnets = [net("100.64.0.0/16")];
        assert_eq!(
            check_against_local(&subnets, GATEWAY.into(), &direct),
            Ok(())
        );
    }

    // Every subnet is checked, not only the last: here the conflict comes
    // first and the rest are fine.
    #[test]
    fn checks_every_subnet_wherever_the_conflict_is() {
        let local = LocalNetworks {
            own_addresses: &[Ipv4Addr::new(10, 0, 0, 7)],
            on_link: &[net("10.0.0.0/24")],
            next_hop: Some(Ipv4Addr::new(10, 0, 0, 1)),
            dns_servers: Some(&[]),
        };
        let subnets = [net("10.0.0.0/24"), net("192.0.2.0/24"), net("10.19.0.0/16")];
        let refused = LocalConflict::IsLocalNetwork(net("10.0.0.0/24"));
        let checked = check_against_local(&subnets, GATEWAY.into(), &local);
        assert_eq!(checked, Err(refused));
    }

    // Security rule: the gateway's own address is routed through the
    // physical network. A route for it alone would contend with that one.
    #[test]
    fn refuses_a_host_route_to_the_gateway_but_not_a_subnet_holding_it() {
        let host = net("198.51.100.1/32");
        assert_eq!(
            checked("198.51.100.1/32", GATEWAY),
            Err(LocalConflict::IsGateway(host))
        );
        assert_eq!(checked("198.51.100.0/24", GATEWAY), Ok(()));
        assert_eq!(checked("198.51.100.2/32", GATEWAY), Ok(()));
    }

    // A route is checked at an address the route itself decides: outside
    // every local network, whose routes are more specific, never the
    // gateway's, and the DNS servers' only when nothing else is left.
    #[test]
    fn a_route_is_probed_where_it_decides() {
        let ip = |text: &str| text.parse::<Ipv4Addr>().unwrap();
        let home = [net("192.168.0.0/24")];
        // The issue's case: a route wider than the home network was probed
        // at 192.168.0.1, inside it, which the local network takes.
        let wide = net("192.168.0.0/16");
        assert_eq!(
            probe_address(&wide, &home, &[], &[]),
            Some(ip("192.168.1.0"))
        );
        assert_eq!(probe_address(&wide, &[], &[], &[]), Some(ip("192.168.0.1")));
        // Several local networks are stepped over, as is the gateway.
        let lans = [net("10.0.0.0/24"), net("10.0.1.0/24")];
        let gateway = ip("10.0.2.0");
        let wide = net("10.0.0.0/16");
        assert_eq!(
            probe_address(&wide, &lans, &[gateway], &[]),
            Some(ip("10.0.2.1"))
        );
        // A DNS server is taken only when nothing else is left.
        let dns = ip("10.255.0.1");
        let tiny = net("10.255.0.0/31");
        assert_eq!(
            probe_address(&tiny, &[], &[], &[dns]),
            Some(ip("10.255.0.0"))
        );
        let host = net("10.255.0.1/32");
        assert_eq!(probe_address(&host, &[], &[], &[dns]), Some(dns));
        assert_eq!(probe_address(&host, &[], &[dns], &[]), None);
        // Nothing outside the local networks: no probe.
        let covered = net("10.0.0.0/23");
        assert_eq!(probe_address(&covered, &lans, &[], &[]), None);
        let edge = net("255.255.255.0/24");
        let last = [net("255.255.255.0/25")];
        assert_eq!(
            probe_address(&edge, &last, &[], &[]),
            Some(ip("255.255.255.128"))
        );
    }

    // The rule against a model that shares nothing with it, on many made-up
    // machines: networks of /8 to /30, nested, around one another and apart,
    // with the router, DNS servers, own addresses and gateway in and out of
    // them. What is accepted harms nothing the machine needs, and gives every
    // subnet an address the model sends through the tunnel; what is refused
    // the model shows harm in.
    #[test]
    fn a_set_is_refused_exactly_when_it_would_harm_the_machine() {
        let (mut accepted, mut inside) = (0, 0);
        for seed in 0..60_000 {
            let world = super::worlds::World::numbered(seed);
            let local = LocalNetworks {
                own_addresses: &world.own,
                on_link: &world.on_link,
                next_hop: world.router,
                dns_servers: world.dns.as_deref(),
            };
            let checked = check_against_local(&world.subnets, world.gateway, &local);
            let harm = world.harm();
            assert_eq!(
                checked.is_err(),
                harm.is_some(),
                "{seed}: {checked:?}, the model: {harm:?}, {world:?}"
            );
            if checked.is_err() {
                continue;
            }
            accepted += 1;
            for subnet in &world.subnets {
                inside += usize::from(local.strictly_hold(subnet));
                let probe = probe_address(subnet, local.on_link, &[world.gateway], &[]);
                let probe = probe.unwrap_or_else(|| panic!("{seed}: no probe: {world:?}"));
                assert!(subnet.contains_addr(probe), "{seed}: {probe} {world:?}");
                assert_ne!(probe, world.gateway, "{seed}");
                let way = world.way(probe, &[*subnet]);
                assert_eq!(way, super::worlds::Way::Tunnel, "{seed}: {probe} {world:?}");
            }
        }
        // Neither answer is rare, and nor is the case this rule is about.
        assert!((5_000..55_000).contains(&accepted), "{accepted} accepted");
        assert!(inside > 2_000, "{inside} inside a local network");
    }

    // A route that local networks cover between them, none of them wider,
    // would carry nothing through the tunnel: it is refused, with a reason.
    #[test]
    fn refuses_a_route_the_local_networks_cover_between_them() {
        let local = LocalNetworks {
            own_addresses: &[Ipv4Addr::new(10, 0, 0, 7)],
            on_link: &[net("10.0.0.0/24"), net("10.0.1.0/24")],
            next_hop: Some(Ipv4Addr::new(10, 0, 0, 1)),
            dns_servers: Some(&[]),
        };
        let covered = net("10.0.0.0/23");
        let checked = check_against_local(&[covered], GATEWAY.into(), &local);
        assert_eq!(checked, Err(LocalConflict::CoveredByLocalNetworks(covered)));
        assert!(
            checked
                .unwrap_err()
                .to_string()
                .contains("none of it would go")
        );
        let wider = [net("10.0.0.0/22")];
        assert_eq!(check_against_local(&wider, GATEWAY.into(), &local), Ok(()));

        // The gateway counts too: a subnet whose one address outside the
        // local network is the gateway has nothing the tunnel would carry.
        let own = Ipv4Addr::new(10, 9, 0, 0);
        let local = LocalNetworks {
            own_addresses: &[own],
            on_link: &[net("10.9.0.0/32")],
            next_hop: None,
            dns_servers: Some(&[]),
        };
        let pair = net("10.9.0.0/31");
        let gateway = Ipv4Addr::new(10, 9, 0, 1);
        let checked = check_against_local(&[pair], gateway, &local);
        assert_eq!(checked, Err(LocalConflict::CoveredByLocalNetworks(pair)));
        assert_eq!(check_against_local(&[pair], GATEWAY.into(), &local), Ok(()));
    }

    // Security rule: an unprivileged client names the gateway's address. It
    // must not be able to name this machine.
    #[test]
    fn refuses_a_gateway_that_is_one_of_the_machines_own_addresses() {
        for own in [[10, 0, 0, 7], [172, 17, 0, 1]] {
            let refused = LocalConflict::GatewayIsOwnAddress(own.into());
            assert_eq!(checked("192.0.2.0/24", own), Err(refused));
        }
    }
}
