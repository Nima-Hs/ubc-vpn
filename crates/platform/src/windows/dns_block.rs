//! Full mode's DNS block on Windows: which packets it takes, and when it is
//! in effect. The Windows Filtering Platform (WFP) is in `filter_engine`.
//!
//! - **Ours** are the objects added in our own session, under [`PROVIDER`]
//!   and [`SUBLAYER`]. The session is dynamic, so Windows removes them when
//!   it ends, and nothing of ours outlives the process: at start-up there is
//!   never anything to remove. Objects under these identifiers that the
//!   session did not add are somebody else's, and are not touched.
//! - **Two layers.** `ALE_AUTH_CONNECT` refuses a connection as a program
//!   makes it, and judges the open ones again when a filter changes.
//!   `OUTBOUND_TRANSPORT` judges each packet, so it also takes what belongs
//!   to a flow that began inbound.
//! - **What passes** is loopback, our tunnel, and the other software layer-3
//!   tunnels ([`Interface::is_layer3_tunnel`]), by their LUIDs. No filter
//!   condition tells a layer-3 tunnel from a layer-2 one, so a tunnel made
//!   later stays blocked until a refresh. No program, user or address passes.
//! - **Windows Defender Firewall** still blocks what it would: our permits
//!   are soft. Our blocks are hard, and our sublayer has the highest weight,
//!   so only a hard permit in another one of that weight could win, and no
//!   layer overrules another. One at the transport layer that lets DNS out
//!   means the block is not in effect ([`lets_dns_out`]). What callout
//!   drivers decide cannot be read, so it does not count.
//! - **The address's interface and the next hop's** must both be the tunnel's
//!   for a new connection: with weak-host sending they can differ.
//! - **Not covered:** packets forwarded for a container or a virtual machine,
//!   whose ports the forwarding layers do not show, and raw frames, which
//!   only an administrator can send.

use std::sync::Mutex;

use windows_sys::Win32::NetworkManagement::IpHelper::IF_TYPE_PROP_VIRTUAL;
use windows_sys::Win32::NetworkManagement::Ndis::{
    NdisMediumIP, NdisPhysicalMediumUnspecified, TUNNEL_TYPE_NONE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_MATCH_EQUAL,
    FWP_MATCH_FLAGS_ALL_SET, FWP_MATCH_RANGE, FWPM_CONDITION_COMPARTMENT_ID,
    FWPM_CONDITION_CURRENT_PROFILE_ID, FWPM_CONDITION_FLAGS, FWPM_CONDITION_INTERFACE_INDEX,
    FWPM_CONDITION_INTERFACE_TYPE, FWPM_CONDITION_IP_DESTINATION_ADDRESS_TYPE,
    FWPM_CONDITION_IP_LOCAL_ADDRESS, FWPM_CONDITION_IP_LOCAL_ADDRESS_TYPE,
    FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_LOCAL_PORT,
    FWPM_CONDITION_IP_NEXTHOP_INTERFACE, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_CONDITION_IPSEC_SECURITY_REALM_ID, FWPM_CONDITION_SUB_INTERFACE_INDEX,
    FWPM_CONDITION_TUNNEL_TYPE, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_FILTER_FLAG_INDEXED,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
};
use windows_sys::Win32::Networking::WinSock::{IPPROTO_TCP, IPPROTO_UDP};

use super::filter_engine::number;
use crate::{DNS_PORTS, Error, Result, Verified, foreign_name, lock};

/// Our provider. Never change it or [`PRODUCT_SUBLAYER`]: they tell the
/// product's objects from everybody else's, in every version.
#[cfg_attr(
    all(feature = "fake", not(test)),
    allow(dead_code, reason = "tests use their own")
)]
pub(super) const PRODUCT_PROVIDER: u128 = 0x6f3b1c2a_7e4d_4b19_9c55_0d1e2f3a4b08;
/// Our sublayer.
#[cfg_attr(
    all(feature = "fake", not(test)),
    allow(dead_code, reason = "tests use their own")
)]
pub(super) const PRODUCT_SUBLAYER: u128 = 0x6f3b1c2a_7e4d_4b19_9c55_0d1e2f3a4b09;
/// The provider tests use instead, so that none can touch the product's.
#[cfg(any(test, feature = "fake"))]
pub(super) const TEST_PROVIDER: u128 = 0xd3c2b1a0_9f8e_4d7c_b6a5_948372615e08;
/// The sublayer tests use instead.
#[cfg(any(test, feature = "fake"))]
pub(super) const TEST_SUBLAYER: u128 = 0xd3c2b1a0_9f8e_4d7c_b6a5_948372615e09;
/// The provider this build uses.
#[cfg(not(any(test, feature = "fake")))]
pub(super) const PROVIDER: u128 = PRODUCT_PROVIDER;
#[cfg(any(test, feature = "fake"))]
pub(super) const PROVIDER: u128 = TEST_PROVIDER;
/// The sublayer this build uses.
#[cfg(not(any(test, feature = "fake")))]
pub(super) const SUBLAYER: u128 = PRODUCT_SUBLAYER;
#[cfg(any(test, feature = "fake"))]
pub(super) const SUBLAYER: u128 = TEST_SUBLAYER;

/// Our sublayer's weight: the highest, so it is judged first.
pub(super) const SUBLAYER_WEIGHT: u16 = u16::MAX;

/// The weight of the filter that permits loopback.
///
/// Of our filters that match a packet, the heaviest decides. The numbers also
/// differ so that each kind can be told from the others when it is read back.
const LOOPBACK_WEIGHT: u8 = 15;
/// The weight of the filter that permits our tunnel.
const TUNNEL_WEIGHT: u8 = 14;
/// The weight of a filter that permits another tunnel.
const OTHER_TUNNEL_WEIGHT: u8 = 13;
/// The weight of the filters that block.
const BLOCK_WEIGHT: u8 = 1;

/// Where a connection is authorized, for IPv4 and IPv6.
const CONNECT: [u128; 2] = [
    number(&FWPM_LAYER_ALE_AUTH_CONNECT_V4),
    number(&FWPM_LAYER_ALE_AUTH_CONNECT_V6),
];
/// Where a packet of a transport protocol leaves, for IPv4 and IPv6.
const TRANSPORT: [u128; 2] = [
    number(&FWPM_LAYER_OUTBOUND_TRANSPORT_V4),
    number(&FWPM_LAYER_OUTBOUND_TRANSPORT_V6),
];
const REMOTE_PORT: u128 = number(&FWPM_CONDITION_IP_REMOTE_PORT);
const PROTOCOL: u128 = number(&FWPM_CONDITION_IP_PROTOCOL);
const FLAGS: u128 = number(&FWPM_CONDITION_FLAGS);
const LOCAL_INTERFACE: u128 = number(&FWPM_CONDITION_IP_LOCAL_INTERFACE);
const NEXT_HOP_INTERFACE: u128 = number(&FWPM_CONDITION_IP_NEXTHOP_INTERFACE);
const PROTOCOLS: [u8; 2] = [IPPROTO_TCP as u8, IPPROTO_UDP as u8];

/// A condition's value, as far as it is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Value {
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    /// From the first port to the second, both included.
    Ports(u16, u16),
    /// Any other kind.
    Other,
}

/// What a packet's field must be. Those of one filter that name the same
/// field are alternatives, and the fields must all hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Condition {
    pub(super) field: u128,
    pub(super) matching: i32,
    pub(super) value: Value,
}

/// A filter, without what Windows adds to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Filter {
    pub(super) layer: u128,
    pub(super) action: u32,
    pub(super) flags: u32,
    /// `None` for one that is not a range from 0 to 15, as ours are.
    pub(super) weight: Option<u8>,
    pub(super) conditions: Vec<Condition>,
}

impl Filter {
    /// The filter in the form in which equal ones are the same.
    fn normal(&self) -> Self {
        let mut normal = self.clone();
        normal.conditions.sort_unstable();
        // Windows sets it for a filter it keeps in an index.
        normal.flags &= !FWPM_FILTER_FLAG_INDEXED;
        normal
    }

    /// The interface this filter is limited to, by the address's interface.
    fn interface(&self) -> Option<u64> {
        let one = |condition: &Condition| match (condition.field, condition.value) {
            (LOCAL_INTERFACE, Value::U64(luid)) => Some(luid),
            _ => None,
        };
        self.conditions.iter().find_map(one)
    }

    /// Our tunnel's interface, if this is a filter of ours that permits it.
    fn tunnel(&self) -> Option<u64> {
        let permits = self.action == FWP_ACTION_PERMIT && self.weight == Some(TUNNEL_WEIGHT);
        self.interface().filter(|_| permits)
    }
}

/// A filter as it was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FoundFilter {
    pub(super) id: u64,
    pub(super) provider: Option<u128>,
    pub(super) sublayer: u128,
    pub(super) filter: Filter,
}

/// A sublayer as it was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FoundSublayer {
    pub(super) key: u128,
    pub(super) provider: Option<u128>,
    pub(super) weight: u16,
}

/// What the filtering platform holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Found {
    /// The keys of the open sessions.
    pub(super) sessions: Vec<u128>,
    /// Whether our provider is there.
    pub(super) has_provider: bool,
    /// Every sublayer.
    pub(super) sublayers: Vec<FoundSublayer>,
    /// Every filter.
    pub(super) filters: Vec<FoundFilter>,
    /// Their display names, for the log only.
    pub(super) names: Names,
}

/// The display names of the sublayers, by key, and of the filters, by id.
/// Only the log reads them: no verdict depends on a name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Names {
    pub(super) sublayers: Vec<(u128, String)>,
    pub(super) filters: Vec<(u64, String)>,
}

impl Names {
    fn sublayer(&self, key: u128) -> &str {
        let one = self.sublayers.iter().find(|(one, _)| *one == key);
        one.map_or("", |(_, name)| name)
    }

    fn filter(&self, id: u64) -> &str {
        let one = self.filters.iter().find(|(one, _)| *one == id);
        one.map_or("", |(_, name)| name)
    }
}

/// Why the block is not in effect, for the log. Only
/// [`Block::judge`] makes one, beside a verdict it does not change.
#[derive(Debug)]
pub(super) enum Miss {
    /// This process holds no block.
    NoBlock,
    /// Windows ended the block's session, and its filters with it.
    SessionEnded,
    /// The block lets another tunnel through.
    OtherTunnel,
    /// The filters under our identifiers are not exactly the ones added.
    NotExactly {
        /// Ours that are gone or changed.
        missing: usize,
        /// Under our identifiers, and not ours.
        extra: usize,
        /// Whether our provider and sublayer are there as added, and no
        /// other sublayer has either identifier.
        frame: bool,
    },
    /// So many interfaces the block lets through are no longer tunnels.
    NotTunnels(usize),
    /// A hard permit of somebody else's lets DNS out.
    Overruled(Overruling),
    /// Something could not be read: the interface, the interfaces or the
    /// filtering platform.
    Unreadable(Error),
}

/// The filter that overrules the block, as far as the log names it: the
/// display names and the condition fields, never a condition's value, which
/// could be a path with a user's name in it.
#[derive(Debug)]
pub(super) struct Overruling {
    pub(super) sublayer: String,
    pub(super) filter: String,
    pub(super) layer: &'static str,
    /// Each condition's field, and its match type in brackets.
    pub(super) fields: Vec<String>,
}

impl std::fmt::Display for Miss {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoBlock => write!(f, "this process holds no block"),
            Self::SessionEnded => write!(f, "the block's session has ended"),
            Self::OtherTunnel => write!(f, "the block is for another tunnel"),
            Self::NotExactly {
                missing,
                extra,
                frame,
            } => {
                let frame = if *frame { "as added" } else { "not as added" };
                write!(
                    f,
                    "the block's filters are not as added: {missing} missing or \
                     changed, {extra} of somebody else's under our identifiers; \
                     the provider and sublayer are {frame}"
                )
            }
            Self::NotTunnels(count) => write!(
                f,
                "interfaces the block lets through that are no longer tunnels: {count}"
            ),
            Self::Overruled(one) => write!(
                f,
                "a hard permit overrules it: sublayer \"{}\", filter \"{}\", \
                 layer {}, conditions [{}]",
                one.sublayer,
                one.filter,
                one.layer,
                one.fields.join(", ")
            ),
            Self::Unreadable(error) => write!(f, "it could not be read: {error}"),
        }
    }
}

/// The names of the condition fields the transport layers have, as the
/// Windows headers spell them without `FWPM_CONDITION_`.
const FIELD_NAMES: [(u128, &str); 16] = [
    (FLAGS, "FLAGS"),
    (number(&FWPM_CONDITION_INTERFACE_INDEX), "INTERFACE_INDEX"),
    (number(&FWPM_CONDITION_INTERFACE_TYPE), "INTERFACE_TYPE"),
    (
        number(&FWPM_CONDITION_IP_DESTINATION_ADDRESS_TYPE),
        "IP_DESTINATION_ADDRESS_TYPE",
    ),
    (number(&FWPM_CONDITION_IP_LOCAL_ADDRESS), "IP_LOCAL_ADDRESS"),
    (
        number(&FWPM_CONDITION_IP_LOCAL_ADDRESS_TYPE),
        "IP_LOCAL_ADDRESS_TYPE",
    ),
    (LOCAL_INTERFACE, "IP_LOCAL_INTERFACE"),
    (number(&FWPM_CONDITION_IP_LOCAL_PORT), "IP_LOCAL_PORT"),
    (PROTOCOL, "IP_PROTOCOL"),
    (
        number(&FWPM_CONDITION_IP_REMOTE_ADDRESS),
        "IP_REMOTE_ADDRESS",
    ),
    (REMOTE_PORT, "IP_REMOTE_PORT"),
    (
        number(&FWPM_CONDITION_SUB_INTERFACE_INDEX),
        "SUB_INTERFACE_INDEX",
    ),
    (number(&FWPM_CONDITION_TUNNEL_TYPE), "TUNNEL_TYPE"),
    (
        number(&FWPM_CONDITION_CURRENT_PROFILE_ID),
        "CURRENT_PROFILE_ID",
    ),
    (
        number(&FWPM_CONDITION_IPSEC_SECURITY_REALM_ID),
        "IPSEC_SECURITY_REALM_ID",
    ),
    (number(&FWPM_CONDITION_COMPARTMENT_ID), "COMPARTMENT_ID"),
];

/// `found`, as the log names it.
fn overruling(found: &FoundFilter, names: &Names) -> Overruling {
    let field = |one: &Condition| {
        let known = FIELD_NAMES.iter().find(|(field, _)| *field == one.field);
        let name = known.map_or_else(
            || format!("{:032x}", one.field),
            |(_, name)| name.to_string(),
        );
        format!("{name} ({})", one.matching)
    };
    let layer = match TRANSPORT.iter().position(|one| *one == found.filter.layer) {
        Some(0) => "OUTBOUND_TRANSPORT_V4",
        Some(_) => "OUTBOUND_TRANSPORT_V6",
        None => "another",
    };
    Overruling {
        sublayer: foreign_name(names.sublayer(found.sublayer)),
        filter: foreign_name(names.filter(found.id)),
        layer,
        fields: found.filter.conditions.iter().map(field).collect(),
    }
}

impl Found {
    /// The filters under our identifiers, whoever added them.
    fn under_ours(&self) -> impl Iterator<Item = &FoundFilter> {
        let ours = |one: &&FoundFilter| one.provider == Some(PROVIDER) || one.sublayer == SUBLAYER;
        self.filters.iter().filter(ours)
    }

    /// Whether anything is under our identifiers.
    fn is_taken(&self) -> bool {
        let ours = |one: &FoundSublayer| one.key == SUBLAYER || one.provider == Some(PROVIDER);
        self.has_provider || self.sublayers.iter().any(ours) || self.under_ours().next().is_some()
    }

    /// Whether something under our identifiers is not `held`'s.
    fn holds_others(&self, held: &[(u64, Filter)]) -> bool {
        let is_theirs =
            |one: &FoundSublayer| (one.key == SUBLAYER) != (one.provider == Some(PROVIDER));
        let is_held = |one: &FoundFilter| held.iter().any(|(id, _)| *id == one.id);
        self.sublayers.iter().any(is_theirs) || self.under_ours().any(|one| !is_held(one))
    }

    /// Whether the filters of `held` are all there as they were added, in our
    /// own sublayer, and nothing else is under our identifiers.
    fn is_exactly(&self, held: &[(u64, Filter)]) -> bool {
        let sublayer = FoundSublayer {
            key: SUBLAYER,
            provider: Some(PROVIDER),
            weight: SUBLAYER_WEIGHT,
        };
        let is_there = |(id, filter): &(u64, Filter)| {
            self.under_ours().any(|one| {
                one.id == *id
                    && one.provider == Some(PROVIDER)
                    && one.sublayer == SUBLAYER
                    && one.filter.normal() == filter.normal()
            })
        };
        self.has_provider
            && self.sublayers.contains(&sublayer)
            && !held.is_empty()
            && held.iter().all(is_there)
            && !self.holds_others(held)
    }

    /// What `held` differs from: how many of its filters are missing or
    /// changed, how many filters under our identifiers are not its, and
    /// whether our provider and sublayer are as added. For the log only:
    /// [`Found::is_exactly`] is the verdict.
    fn differences(&self, held: &[(u64, Filter)]) -> Miss {
        let is_there = |(id, filter): &&(u64, Filter)| {
            self.under_ours().any(|one| {
                one.id == *id
                    && one.provider == Some(PROVIDER)
                    && one.sublayer == SUBLAYER
                    && one.filter.normal() == filter.normal()
            })
        };
        let is_held = |one: &&FoundFilter| held.iter().any(|(id, _)| *id == one.id);
        let sublayer = FoundSublayer {
            key: SUBLAYER,
            provider: Some(PROVIDER),
            weight: SUBLAYER_WEIGHT,
        };
        let is_theirs =
            |one: &FoundSublayer| (one.key == SUBLAYER) != (one.provider == Some(PROVIDER));
        Miss::NotExactly {
            missing: held.iter().filter(|one| !is_there(one)).count(),
            extra: self.under_ours().filter(|one| !is_held(one)).count(),
            frame: self.has_provider
                && self.sublayers.contains(&sublayer)
                && !self.sublayers.iter().any(is_theirs),
        }
    }

    /// A filter that is not ours and overrules the block for an interface
    /// that is not in `free`, if there is one.
    ///
    /// Windows does not say which of two sublayers of one weight is judged
    /// first, so one as heavy as ours counts.
    fn overruling(&self, free: &[u64]) -> Option<&FoundFilter> {
        let is_as_heavy = |key: u128| {
            let mut layers = self.sublayers.iter();
            layers.any(|one| one.key == key && one.weight == SUBLAYER_WEIGHT)
        };
        self.filters.iter().find(|one| {
            one.sublayer != SUBLAYER && is_as_heavy(one.sublayer) && lets_dns_out(&one.filter, free)
        })
    }
}

/// Whether `filter`, in a sublayer as heavy as ours, could let DNS out by an
/// interface that is not in `free`, whatever our filters say.
///
/// A condition that is not understood is taken to match.
fn lets_dns_out(filter: &Filter, free: &[u64]) -> bool {
    let is_hard = filter.flags & FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT != 0;
    if filter.action != FWP_ACTION_PERMIT || !is_hard || !TRANSPORT.contains(&filter.layer) {
        return false;
    }
    let could = |field: u128, one_could: &dyn Fn(i32, Value) -> bool| {
        let mut named = filter.conditions.iter().filter(|one| one.field == field);
        let is_open = named.clone().next().is_none();
        is_open || named.any(|one| one_could(one.matching, one.value))
    };
    let port = could(REMOTE_PORT, &|matching, value| match (matching, value) {
        (FWP_MATCH_EQUAL, Value::U16(port)) => DNS_PORTS.contains(&port),
        (FWP_MATCH_RANGE, Value::Ports(low, high)) => {
            DNS_PORTS.iter().any(|port| (low..=high).contains(port))
        }
        _ => true,
    });
    let protocol = could(PROTOCOL, &|matching, value| match (matching, value) {
        (FWP_MATCH_EQUAL, Value::U8(protocol)) => PROTOCOLS.contains(&protocol),
        _ => true,
    });
    let outside = could(FLAGS, &|matching, value| match (matching, value) {
        (FWP_MATCH_FLAGS_ALL_SET, Value::U32(flags)) => flags & FWP_CONDITION_FLAG_IS_LOOPBACK == 0,
        _ => true,
    });
    let blocked = could(
        LOCAL_INTERFACE,
        &|matching, value| match (matching, value) {
            (FWP_MATCH_EQUAL, Value::U64(luid)) => !free.contains(&luid),
            _ => true,
        },
    );
    port && protocol && outside && blocked
}

/// A network interface, as the kernel describes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Interface {
    pub(super) luid: u64,
    /// The IANA type.
    pub(super) kind: u32,
    /// The NDIS medium.
    pub(super) medium: i32,
    /// The NDIS physical medium.
    pub(super) physical_medium: i32,
    /// The kind of encapsulation.
    pub(super) tunnel_type: i32,
    /// Whether it is hardware, has a connector, or is a filter over another
    /// interface.
    pub(super) is_physical: bool,
}

impl Interface {
    /// Whether it is a software layer-3 tunnel, such as Wintun's.
    ///
    /// The kernel has this from the driver, which only an administrator can
    /// install. Wintun's and OpenVPN's devices are virtual and carry IP
    /// packets. A TAP device is as virtual but carries Ethernet frames.
    /// Windows' own VPNs, mobile broadband and the rest are of other types.
    pub(super) fn is_layer3_tunnel(&self) -> bool {
        self.kind == IF_TYPE_PROP_VIRTUAL
            && self.medium == NdisMediumIP
            && self.physical_medium == NdisPhysicalMediumUnspecified
            && self.tunnel_type == TUNNEL_TYPE_NONE
            && !self.is_physical
    }
}

/// The LUIDs of the layer-3 tunnels of `interfaces`, in order.
fn layer3_tunnels(interfaces: &[Interface]) -> Vec<u64> {
    let tunnels = interfaces.iter().filter(|one| one.is_layer3_tunnel());
    let mut luids: Vec<u64> = tunnels.map(|one| one.luid).collect();
    luids.sort_unstable();
    luids
}

/// The filters of a block that lets `tunnel` and `others` through.
fn plan(tunnel: u64, others: &[u64]) -> Vec<Filter> {
    let condition = |field, value| Condition {
        field,
        matching: FWP_MATCH_EQUAL,
        value,
    };
    let ports = DNS_PORTS.map(|port| condition(REMOTE_PORT, Value::U16(port)));
    let protocols = PROTOCOLS.map(|one| condition(PROTOCOL, Value::U8(one)));
    let dns: Vec<Condition> = ports.into_iter().chain(protocols).collect();
    let filter = |layer: u128, action: u32, weight: u8, more: &[Condition]| Filter {
        layer,
        action,
        flags: 0,
        weight: Some(weight),
        conditions: dns.iter().chain(more).copied().collect(),
    };
    let loopback = Condition {
        field: FLAGS,
        matching: FWP_MATCH_FLAGS_ALL_SET,
        value: Value::U32(FWP_CONDITION_FLAG_IS_LOOPBACK),
    };
    let others = others.iter().filter(|luid| **luid != tunnel);
    let mut tunnels = vec![(tunnel, TUNNEL_WEIGHT)];
    tunnels.extend(others.map(|luid| (*luid, OTHER_TUNNEL_WEIGHT)));

    let mut filters = Vec::new();
    for layer in CONNECT.into_iter().chain(TRANSPORT) {
        filters.push(filter(layer, FWP_ACTION_BLOCK, BLOCK_WEIGHT, &[]));
        filters.push(filter(
            layer,
            FWP_ACTION_PERMIT,
            LOOPBACK_WEIGHT,
            &[loopback],
        ));
        for (luid, weight) in &tunnels {
            let mut limits = vec![condition(LOCAL_INTERFACE, Value::U64(*luid))];
            // The transport layers do not show the next hop's interface.
            if CONNECT.contains(&layer) {
                limits.push(condition(NEXT_HOP_INTERFACE, Value::U64(*luid)));
            }
            filters.push(filter(layer, FWP_ACTION_PERMIT, *weight, &limits));
        }
    }
    filters
}

/// The filtering platform and the interfaces, as the block needs them.
pub(super) trait System: Send + Sync {
    /// Reads every interface there is.
    fn interfaces(&self) -> Result<Vec<Interface>>;

    /// The interface named `name`, or [`Error::NotFound`].
    fn luid(&self, name: &str) -> Result<u64>;

    /// Opens a session whose objects go when it ends.
    fn open(&self) -> Result<Box<dyn Session>>;

    /// Reads what the filtering platform holds, changing nothing.
    fn read(&self) -> Result<Found>;
}

/// An open session. Dropping it ends it, which removes what it added.
pub(super) trait Session: Send {
    /// What tells it from every other session.
    fn key(&self) -> u128;

    /// Replaces our provider, sublayer and filters, in one transaction.
    ///
    /// `old` are the ids of the filters to remove. Those gone already do not
    /// matter. Answers the ids of the new ones, in order.
    ///
    /// # Errors
    ///
    /// Each leaves what was there. [`Error::AlreadyExists`]: somebody else's
    /// provider or sublayer has our identifier.
    fn replace(&mut self, old: &[u64], filters: &[Filter]) -> Result<Vec<u64>>;

    /// Removes our provider, sublayer and the filters `old`, in one
    /// transaction. An error leaves what was there.
    fn remove(&mut self, old: &[u64]) -> Result<()>;
}

/// Our session, with the filters it added and their ids.
struct Held {
    session: Box<dyn Session>,
    filters: Vec<(u64, Filter)>,
}

impl Held {
    fn ids(&self) -> Vec<u64> {
        self.filters.iter().map(|(id, _)| *id).collect()
    }

    /// Whether Windows still has the session. It ends all of them when the
    /// filtering service stops, with what they added.
    fn is_open(&self, found: &Found) -> bool {
        found.sessions.contains(&self.session.key())
    }

    /// The tunnel the block is for.
    fn tunnel(&self) -> Option<u64> {
        let mut filters = self.filters.iter();
        filters.find_map(|(_, filter)| filter.tunnel())
    }

    fn replace(&mut self, found: &Found, filters: Vec<Filter>) -> Result<()> {
        if found.holds_others(&self.filters) {
            return Err(Error::AlreadyExists);
        }
        let ids = self.session.replace(&self.ids(), &filters)?;
        self.filters = ids.into_iter().zip(filters).collect();
        Ok(())
    }
}

/// The DNS block of this process.
pub(super) struct Block<S> {
    system: S,
    /// Our session, while there is a block, which ends with it. It says what
    /// is ours, never that it is there: that is read from Windows.
    held: Mutex<Option<Held>>,
}

impl<S: System> Block<S> {
    pub(super) fn new(system: S) -> Self {
        let held = Mutex::new(None);
        Self { system, held }
    }

    /// The system the block is made in.
    pub(super) fn system(&self) -> &S {
        &self.system
    }

    /// The filters a block for `tunnel` has now.
    fn plan(&self, tunnel: u64) -> Result<Vec<Filter>> {
        let interfaces = self.system.interfaces()?;
        Ok(plan(tunnel, &layer3_tunnels(&interfaces)))
    }

    /// Does what [`crate::Dns::block_dns`] says.
    pub(super) fn set(&self, tunnel: &str) -> Result<()> {
        let mut held = lock(&self.held);
        let filters = self.plan(self.system.luid(tunnel)?)?;
        let found = self.system.read()?;
        if held.as_ref().is_some_and(|held| !held.is_open(&found)) {
            *held = None;
        }
        if let Some(held) = held.as_mut() {
            return held.replace(&found, filters);
        }

        if found.is_taken() {
            return Err(Error::AlreadyExists);
        }
        let mut new = Held {
            session: self.system.open()?,
            filters: Vec::new(),
        };
        new.replace(&found, filters)?;
        *held = Some(new);
        Ok(())
    }

    /// Does what [`crate::Dns::refresh_dns_block`] says.
    pub(super) fn refresh(&self, tunnel: &str) -> Result<()> {
        let mut held = lock(&self.held);
        let Some(held) = held.as_mut() else {
            return Err(Error::NotFound);
        };
        let tunnel = self.system.luid(tunnel)?;
        let filters = self.plan(tunnel)?;
        let found = self.system.read()?;
        if !held.is_open(&found) || held.tunnel() != Some(tunnel) {
            return Err(Error::NotFound);
        }
        // A change judges every open connection again, so it is made only if
        // there is something to change.
        let is_same = held.filters.iter().map(|(_, one)| one).eq(&filters);
        if is_same && found.is_exactly(&held.filters) {
            return Ok(());
        }
        held.replace(&found, filters)
    }

    /// Does what [`crate::Dns::unblock_dns`] says.
    pub(super) fn clear(&self) -> Result<()> {
        let mut held = lock(&self.held);
        let Some(block) = held.as_mut() else {
            return Ok(());
        };
        let found = self.system.read()?;
        if block.is_open(&found) {
            let ids = block.ids();
            block.session.remove(&ids)?;
        }
        *held = None;
        Ok(())
    }

    /// Does what [`crate::Dns::dns_block_matches`] says.
    #[cfg(test)]
    pub(super) fn matches(&self, tunnel: &str) -> Verified {
        self.judge(tunnel).0
    }

    /// Does what [`crate::Dns::dns_block_matches`] says, and says why for
    /// anything but [`Verified::Yes`].
    pub(super) fn judge(&self, tunnel: &str) -> (Verified, Option<Miss>) {
        let held = lock(&self.held);
        let Some(held) = held.as_ref() else {
            return (Verified::No, Some(Miss::NoBlock));
        };
        match self.miss(held, tunnel) {
            Ok(None) => (Verified::Yes, None),
            Ok(Some(miss)) => (Verified::No, Some(miss)),
            Err(Error::NotFound) => (Verified::No, Some(Miss::Unreadable(Error::NotFound))),
            Err(error) => (Verified::Unknown, Some(Miss::Unreadable(error))),
        }
    }

    /// Why the block is not in effect, or `None` when it is.
    fn miss(&self, held: &Held, tunnel: &str) -> Result<Option<Miss>> {
        let tunnel = self.system.luid(tunnel)?;
        let interfaces = self.system.interfaces()?;
        let found = self.system.read()?;
        let mut free = layer3_tunnels(&interfaces);
        free.push(tunnel);
        // An interface that has gone passes nothing. One that is there and
        // not a tunnel any more would.
        let is_safe = |luid: &u64| {
            let is_gone = interfaces.iter().all(|one| one.luid != *luid);
            free.contains(luid) || is_gone
        };
        let permitted = held.filters.iter().filter_map(|(_, one)| one.interface());
        let mut not_tunnels: Vec<u64> = permitted.filter(|luid| !is_safe(luid)).collect();
        not_tunnels.sort_unstable();
        not_tunnels.dedup();
        let not_tunnels = not_tunnels.len();
        let miss = if !held.is_open(&found) {
            Miss::SessionEnded
        } else if held.tunnel() != Some(tunnel) {
            Miss::OtherTunnel
        } else if !found.is_exactly(&held.filters) {
            found.differences(&held.filters)
        } else if not_tunnels > 0 {
            Miss::NotTunnels(not_tunnels)
        } else if let Some(one) = found.overruling(&free) {
            Miss::Overruled(overruling(one, &found.names))
        } else {
            return Ok(None);
        };
        Ok(Some(miss))
    }

    /// Whether this process's block is there, for some tunnel.
    pub(super) fn is_there(&self) -> Result<bool> {
        let held = lock(&self.held);
        let Some(held) = held.as_ref() else {
            return Ok(false);
        };
        let found = self.system.read()?;
        Ok(held.is_open(&found) && found.is_exactly(&held.filters))
    }
}
