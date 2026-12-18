//! Tests of the DNS block's rules, on a filtering platform in memory.

use std::sync::{Arc, Mutex};

use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
    FWPM_FILTER_FLAG_INDEXED,
};

use super::dns_block::*;
use crate::{Error, Result, Verified, lock};

const CARD: u64 = 6;
const TUNNEL: u64 = 100;
const SECOND: u64 = 200;
const TAP: u64 = 300;
const LATER: u64 = 400;

const LAYERS: [u128; 4] = [
    // ALE_AUTH_CONNECT, then OUTBOUND_TRANSPORT, each for IPv4 and IPv6, as
    // Microsoft's headers have them.
    0xc38d57d1_05a7_4c33_904f_7fbceee60e82,
    0x4a72393b_319f_44bc_84c3_ba54dcb3b6b4,
    0x09e61aea_d214_46e2_9b21_b26b0b2f28c8,
    0xe1735bde_013f_4655_b351_a49e15762df0,
];
const PORT: u128 = 0xc35a604d_d22b_4e1a_91b4_68f674ee674b;
const PROTOCOL: u128 = 0x3971ef2b_623e_4f9a_8cb1_6e79b806b9a7;
const FLAGS: u128 = 0x632ce23b_5167_435c_86d7_e903684aa80c;
const LOCAL: u128 = 0x4cd62a49_59c3_4969_b7f3_bda5d32890a4;
const NEXT_HOP: u128 = 0x93ae8f5b_7f6f_4719_98c8_14e97429ef04;
/// Not a field the product uses.
const OTHER_FIELD: u128 = 0xd78e1e87_8644_4ea5_9437_d809ecefc971;

fn interface(luid: u64, kind: u32, medium: i32) -> Interface {
    Interface {
        luid,
        kind,
        medium,
        physical_medium: 0,
        tunnel_type: 0,
        is_physical: false,
    }
}

fn tunnel(luid: u64) -> Interface {
    interface(luid, 53, 19)
}

/// The filtering platform, the interfaces, and what fails.
#[derive(Default)]
struct Machine {
    interfaces: Vec<Interface>,
    found: Found,
    next: u64,
    opened: usize,
    replaced: usize,
    fails: &'static str,
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<Machine>>);

impl Fake {
    fn with<T>(&self, work: impl FnOnce(&mut Machine) -> T) -> T {
        work(&mut lock(&self.0))
    }

    fn end_session(&self, key: u128) {
        self.with(|machine| {
            machine.found.sessions.retain(|one| *one != key);
            machine.found.has_provider = false;
            machine.found.sublayers.retain(|one| one.key != SUBLAYER);
            machine.found.filters.retain(|one| one.sublayer != SUBLAYER);
        });
    }
}

impl System for Fake {
    fn interfaces(&self) -> Result<Vec<Interface>> {
        self.with(|machine| match machine.fails {
            "interfaces" => Err(Error::Closed),
            _ => Ok(machine.interfaces.clone()),
        })
    }

    fn luid(&self, name: &str) -> Result<u64> {
        let luid = match name {
            "tunnel" => TUNNEL,
            "second" => SECOND,
            "card" => CARD,
            _ => return Err(Error::NotFound),
        };
        let interfaces = self.with(|machine| machine.interfaces.clone());
        let there = interfaces.iter().any(|one| one.luid == luid);
        there.then_some(luid).ok_or(Error::NotFound)
    }

    fn open(&self) -> Result<Box<dyn Session>> {
        self.with(|machine| {
            machine.opened += 1;
            let key = 1000 + machine.opened as u128;
            machine.found.sessions.push(key);
            let fake = self.clone();
            Ok(Box::new(FakeSession { fake, key }) as Box<dyn Session>)
        })
    }

    fn read(&self) -> Result<Found> {
        self.with(|machine| match machine.fails {
            "read" => Err(Error::Closed),
            _ => Ok(machine.found.clone()),
        })
    }
}

struct FakeSession {
    fake: Fake,
    key: u128,
}

impl Drop for FakeSession {
    fn drop(&mut self) {
        // Only a session that is open takes what is there with it.
        let open = self
            .fake
            .with(|machine| machine.found.sessions.contains(&self.key));
        if open {
            self.fake.end_session(self.key);
        }
    }
}

impl Session for FakeSession {
    fn key(&self) -> u128 {
        self.key
    }

    fn replace(&mut self, old: &[u64], filters: &[Filter]) -> Result<Vec<u64>> {
        self.fake.with(|machine| {
            if machine.fails == "replace" {
                return Err(Error::Closed);
            }
            machine.replaced += 1;
            let found = &mut machine.found;
            found.filters.retain(|one| !old.contains(&one.id));
            found.sublayers.retain(|one| one.key != SUBLAYER);
            found.sublayers.push(OURS);
            found.has_provider = true;
            let mut ids = Vec::new();
            for filter in filters {
                machine.next += 1;
                ids.push(machine.next);
                machine.found.filters.push(FoundFilter {
                    id: machine.next,
                    provider: Some(PROVIDER),
                    sublayer: SUBLAYER,
                    filter: filter.clone(),
                });
            }
            Ok(ids)
        })
    }

    fn remove(&mut self, old: &[u64]) -> Result<()> {
        self.fake.with(|machine| {
            if machine.fails == "remove" {
                return Err(Error::Closed);
            }
            machine.found.filters.retain(|one| !old.contains(&one.id));
            machine.found.sublayers.retain(|one| one.key != SUBLAYER);
            machine.found.has_provider = false;
            Ok(())
        })
    }
}

const OURS: FoundSublayer = FoundSublayer {
    key: SUBLAYER,
    provider: Some(PROVIDER),
    weight: 0xffff,
};

/// Somebody else's sublayer, as heavy as ours.
const THEIR_LAYER: u128 = 7;

fn fake() -> Fake {
    let fake = Fake::default();
    fake.with(|machine| {
        machine.interfaces = vec![
            interface(CARD, 6, 0),
            tunnel(TUNNEL),
            tunnel(SECOND),
            interface(TAP, 53, 0),
        ];
        machine.next = 50;
        machine.found.sublayers.push(FoundSublayer {
            key: THEIR_LAYER,
            provider: Some(8),
            weight: 0xffff,
        });
    });
    fake
}

/// A block for `tunnel`, and the machine it is on.
fn blocked() -> (Fake, Block<Fake>) {
    let fake = fake();
    let block = Block::new(fake.clone());
    assert_eq!(block.set("tunnel"), Ok(()));
    assert_eq!(block.matches("tunnel"), Verified::Yes);
    (fake, block)
}

fn filters(fake: &Fake) -> Vec<Filter> {
    let found = fake.with(|machine| machine.found.filters.clone());
    found.into_iter().map(|one| one.filter).collect()
}

/// Whether our filters let a packet out: one for `port` over `protocol`, from
/// an address of `local`, by `next_hop`. Of those that match, the heaviest
/// decides, as Windows has it.
#[derive(Debug, Clone, Copy)]
struct Packet {
    layer: u128,
    port: u16,
    protocol: u8,
    local: u64,
    next_hop: u64,
    loopback: bool,
}

fn passes(filters: &[Filter], packet: Packet) -> bool {
    let holds = |one: &Condition| match (one.field, one.matching, one.value) {
        (PORT, 0, Value::U16(port)) => packet.port == port,
        (PROTOCOL, 0, Value::U8(protocol)) => packet.protocol == protocol,
        (FLAGS, 6, Value::U32(flags)) => u32::from(packet.loopback) & flags == flags,
        (LOCAL, 0, Value::U64(luid)) => packet.local == luid,
        (NEXT_HOP, 0, Value::U64(luid)) => packet.next_hop == luid,
        other => panic!("a condition no packet is known by: {other:?}"),
    };
    let matches = |filter: &&Filter| {
        let mut fields = filter.conditions.iter().map(|one| one.field);
        filter.layer == packet.layer
            && fields.all(|field| {
                let mut named = filter.conditions.iter().filter(|one| one.field == field);
                named.any(holds)
            })
    };
    let decides = filters.iter().filter(matches).max_by_key(|one| one.weight);
    decides.is_none_or(|one| one.action == FWP_ACTION_PERMIT)
}

// Security rule: DNS leaves by our tunnel, loopback or another layer-3
// tunnel only. The numbers are written out, so a wrong constant fails.
#[test]
fn dns_passes_by_tunnels_and_loopback_alone() {
    let (fake, _block) = blocked();
    let filters = filters(&fake);
    for layer in LAYERS {
        for port in [53, 853] {
            for protocol in [6, 17] {
                for (luid, loopback, wanted) in [
                    (TUNNEL, false, true),
                    (SECOND, false, true),
                    (CARD, true, true),
                    (CARD, false, false),
                    (TAP, false, false),
                    (LATER, false, false),
                ] {
                    let packet = Packet {
                        layer,
                        port,
                        protocol,
                        local: luid,
                        next_hop: luid,
                        loopback,
                    };
                    assert_eq!(passes(&filters, packet), wanted, "{packet:?}");
                }
            }
        }
    }
}

#[test]
fn nothing_but_dns_is_touched() {
    let (fake, _block) = blocked();
    let filters = filters(&fake);
    for layer in LAYERS {
        for (port, protocol) in [52, 54, 443, 852, 854]
            .into_iter()
            .flat_map(|port| [(port, 6), (port, 17)])
            .chain([(53, 1), (53, 58), (853, 132)])
        {
            let packet = Packet {
                layer,
                port,
                protocol,
                local: CARD,
                next_hop: CARD,
                loopback: false,
            };
            assert!(passes(&filters, packet), "{packet:?}");
        }
    }
}

// Security rule: with weak-host sending, a tunnel's address can send by the
// card, and the card's address by the tunnel.
#[test]
fn a_new_connection_needs_both_interfaces_to_be_the_tunnels() {
    let (fake, _block) = blocked();
    let filters = filters(&fake);
    for layer in &LAYERS[..2] {
        for (local, next_hop) in [(TUNNEL, CARD), (CARD, TUNNEL), (TUNNEL, SECOND)] {
            let packet = Packet {
                layer: *layer,
                port: 53,
                protocol: 17,
                local,
                next_hop,
                loopback: false,
            };
            assert!(!passes(&filters, packet), "{packet:?}");
        }
    }
}

// Security rule: our permits must not stop the firewall from blocking.
#[test]
fn no_filter_of_ours_is_a_hard_permit() {
    let (fake, _block) = blocked();
    assert!(filters(&fake).iter().all(|one| one.flags == 0));
}

// Each kind of filter has its own weight, by which it is told apart when it
// is read back: the tunnel's from the other tunnels'.
#[test]
fn each_kind_of_filter_has_its_own_weight() {
    let (fake, block) = blocked();
    for one in filters(&fake) {
        let luid = one.conditions.iter().find(|one| one.field == LOCAL);
        let weight = match (one.action, luid.map(|one| one.value)) {
            (FWP_ACTION_BLOCK, None) => 1,
            (FWP_ACTION_PERMIT, None) => 15,
            (FWP_ACTION_PERMIT, Some(Value::U64(TUNNEL))) => 14,
            (FWP_ACTION_PERMIT, Some(Value::U64(SECOND))) => 13,
            other => panic!("a filter of no kind: {other:?}"),
        };
        assert_eq!(one.weight, Some(weight), "{one:?}");
    }
    assert_eq!(block.matches("second"), Verified::No);
}

// The transport layers have no next hop's interface, and Windows refuses a
// filter with a field its layer does not have.
#[test]
fn only_the_connect_layers_name_the_next_hop() {
    let (fake, _block) = blocked();
    for one in filters(&fake) {
        let names = one.conditions.iter().any(|one| one.field == NEXT_HOP);
        let is_connect = LAYERS[..2].contains(&one.layer);
        let permits_one = one.conditions.iter().any(|one| one.field == LOCAL);
        assert_eq!(names, is_connect && permits_one, "{one:?}");
    }
}

// Security rule: a kind that is not known to be a software layer-3 tunnel is
// blocked. The numbers are those Microsoft's headers give.
#[test]
fn only_a_software_layer_3_device_is_a_tunnel() {
    assert!(tunnel(1).is_layer3_tunnel());
    let with = |change: fn(&mut Interface)| {
        let mut one = tunnel(1);
        change(&mut one);
        one
    };
    for one in [
        // A network card, Wi-Fi, loopback, TAP, PPP, Windows' IPsec and
        // Teredo, mobile broadband, and one of no known type.
        interface(1, 6, 0),
        interface(1, 71, 16),
        interface(1, 24, 17),
        interface(1, 53, 0),
        interface(1, 23, 12),
        interface(1, 131, 12),
        interface(1, 131, 15),
        interface(1, 243, 19),
        interface(1, 244, 19),
        interface(1, 6, 19),
        interface(1, 53, 15),
        interface(1, 1, 19),
        // A bridge.
        interface(1, 209, 0),
        with(|one| one.physical_medium = 14),
        with(|one| one.tunnel_type = 14),
        with(|one| one.is_physical = true),
    ] {
        assert!(!one.is_layer3_tunnel(), "{one:?}");
    }
}

#[test]
fn a_tunnel_made_later_passes_after_a_refresh() {
    let (fake, block) = blocked();
    fake.with(|machine| machine.interfaces.push(tunnel(LATER)));
    let by_later = Packet {
        layer: LAYERS[2],
        port: 53,
        protocol: 17,
        local: LATER,
        next_hop: LATER,
        loopback: false,
    };
    assert!(!passes(&filters(&fake), by_later));
    // It is stricter than it could be, and so in effect.
    assert_eq!(block.matches("tunnel"), Verified::Yes);
    assert_eq!(block.refresh("tunnel"), Ok(()));
    assert!(passes(&filters(&fake), by_later));
    assert_eq!(block.matches("tunnel"), Verified::Yes);
}

// Security rule: an interface that is let through and is not a tunnel any
// more is a way out.
#[test]
fn an_interface_that_stops_being_a_tunnel_is_let_through_no_longer() {
    let (fake, block) = blocked();
    fake.with(|machine| machine.interfaces[2] = interface(SECOND, 6, 0));
    assert_eq!(block.matches("tunnel"), Verified::No);
    assert_eq!(block.refresh("tunnel"), Ok(()));
    assert_eq!(block.matches("tunnel"), Verified::Yes);
    let is_for_second = |one: &Filter| {
        one.conditions
            .iter()
            .any(|one| one.value == Value::U64(SECOND))
    };
    assert!(!filters(&fake).iter().any(is_for_second));
}

#[test]
fn another_tunnel_that_goes_away_does_not_end_the_block() {
    let (fake, block) = blocked();
    fake.with(|machine| machine.interfaces.retain(|one| one.luid != SECOND));
    assert_eq!(block.matches("tunnel"), Verified::Yes);
    assert_eq!(block.refresh("tunnel"), Ok(()));
    assert_eq!(block.matches("tunnel"), Verified::Yes);
}

#[test]
fn without_its_tunnel_the_block_does_not_match_and_stays() {
    let (fake, block) = blocked();
    fake.with(|machine| machine.interfaces.retain(|one| one.luid != TUNNEL));
    assert_eq!(block.matches("tunnel"), Verified::No);
    assert_eq!(block.refresh("tunnel"), Err(Error::NotFound));
    assert_eq!(block.set("tunnel"), Err(Error::NotFound));
    assert!(!filters(&fake).is_empty());
}

// A refresh judges open connections again, so it is made for a reason.
#[test]
fn a_refresh_with_nothing_new_changes_nothing() {
    let (fake, block) = blocked();
    assert_eq!(block.refresh("tunnel"), Ok(()));
    assert_eq!(fake.with(|machine| machine.replaced), 1);
}

#[test]
fn a_refresh_is_for_the_blocks_own_tunnel() {
    let (_fake, block) = blocked();
    assert_eq!(block.refresh("second"), Err(Error::NotFound));
    assert_eq!(block.refresh("gone"), Err(Error::NotFound));
    let none = Block::new(fake());
    assert_eq!(none.refresh("tunnel"), Err(Error::NotFound));
    assert_eq!(none.matches("tunnel"), Verified::No);
}

#[test]
fn a_block_moves_to_another_tunnel() {
    let (_fake, block) = blocked();
    assert_eq!(block.matches("second"), Verified::No);
    assert_eq!(block.set("second"), Ok(()));
    assert_eq!(block.matches("second"), Verified::Yes);
    assert_eq!(block.matches("tunnel"), Verified::No);
    assert_eq!(block.refresh("tunnel"), Err(Error::NotFound));
}

// Security rule: the answer is what Windows has, each time.
#[test]
fn a_change_behind_our_back_is_seen_and_mended() {
    let changes: [(&str, Change); 10] = [
        ("a filter gone", |found| drop(found.filters.remove(0))),
        ("no filter", |found| found.filters.clear()),
        ("a permit for a block", |found| {
            let mut all = found.filters.iter_mut();
            let blocks = all.find(|one| one.filter.action == FWP_ACTION_BLOCK);
            blocks.unwrap().filter.action = FWP_ACTION_PERMIT;
        }),
        ("a narrower filter", |found| {
            found.filters[0].filter.conditions.push(Condition {
                field: OTHER_FIELD,
                matching: 0,
                value: Value::U8(1),
            });
        }),
        ("another weight", |found| {
            found.filters[0].filter.weight = Some(0)
        }),
        ("another layer", |found| found.filters[0].filter.layer = 1),
        ("a disabled filter", |found| {
            found.filters[0].filter.flags = 32
        }),
        ("another sublayer's weight", |found| {
            let mut layers = found.sublayers.iter_mut();
            layers.find(|one| one.key == SUBLAYER).unwrap().weight = 1;
        }),
        ("no sublayer", |found| {
            found.sublayers.retain(|one| one.key != SUBLAYER)
        }),
        ("no provider", |found| found.has_provider = false),
    ];
    for (what, change) in changes {
        let (fake, block) = blocked();
        fake.with(|machine| change(&mut machine.found));
        assert_eq!(block.matches("tunnel"), Verified::No, "{what}");
        assert_eq!(block.refresh("tunnel"), Ok(()), "{what}");
        assert_eq!(block.matches("tunnel"), Verified::Yes, "{what}");
    }
}

// Security rule: Windows ends every session when its filtering service
// stops. The filters are then gone, or somebody else's of the same ids.
#[test]
fn a_session_that_has_ended_is_seen_and_replaced() {
    let (fake, block) = blocked();
    fake.end_session(1001);
    assert_eq!(block.matches("tunnel"), Verified::No);
    assert_eq!(block.refresh("tunnel"), Err(Error::NotFound));
    assert_eq!(block.set("tunnel"), Ok(()));
    assert_eq!(block.matches("tunnel"), Verified::Yes);
    assert_eq!(fake.with(|machine| machine.opened), 2);

    let (fake, block) = blocked();
    fake.with(|machine| machine.found.sessions.clear());
    assert_eq!(block.matches("tunnel"), Verified::No);
    assert_eq!(block.is_there(), Ok(false));
    assert_eq!(block.set("tunnel"), Err(Error::AlreadyExists));
}

#[test]
fn the_index_flag_and_the_order_of_conditions_are_windows_own() {
    let (fake, block) = blocked();
    fake.with(|machine| {
        for one in &mut machine.found.filters {
            one.filter.flags |= FWPM_FILTER_FLAG_INDEXED;
            one.filter.conditions.reverse();
        }
        machine.found.filters.reverse();
    });
    assert_eq!(block.matches("tunnel"), Verified::Yes);
}

/// What somebody else does.
type Change = fn(&mut Found);

/// Somebody else's objects under our identifiers.
fn theirs() -> [(&'static str, Change); 5] {
    fn add(found: &mut Found, provider: Option<u128>, sublayer: u128) {
        found.filters.push(FoundFilter {
            id: 9,
            provider,
            sublayer,
            filter: Filter {
                layer: 1,
                action: FWP_ACTION_PERMIT,
                flags: 0,
                weight: None,
                conditions: Vec::new(),
            },
        });
    }
    [
        ("a filter in our sublayer", |found| {
            add(found, None, SUBLAYER)
        }),
        ("a filter of our provider", |found| {
            add(found, Some(PROVIDER), 5)
        }),
        ("a filter of both", |found| {
            add(found, Some(PROVIDER), SUBLAYER)
        }),
        ("a sublayer of our provider", |found| {
            found.sublayers.push(FoundSublayer {
                key: 5,
                provider: Some(PROVIDER),
                weight: 1,
            });
        }),
        ("our sublayer, not our provider's", |found| {
            found.sublayers.retain(|one| one.key != SUBLAYER);
            found.sublayers.push(FoundSublayer {
                key: SUBLAYER,
                provider: None,
                weight: 0xffff,
            });
        }),
    ]
}

// Security rule: somebody else's objects are refused and never touched.
#[test]
fn somebody_elses_objects_are_refused_and_stay() {
    let only_provider: (&str, Change) = ("our provider", |found| found.has_provider = true);
    for (what, put) in theirs().into_iter().chain([only_provider]) {
        let fake = fake();
        fake.with(|machine| put(&mut machine.found));
        let before = fake.with(|machine| machine.found.clone());
        let block = Block::new(fake.clone());
        assert_eq!(block.set("tunnel"), Err(Error::AlreadyExists), "{what}");
        assert_eq!(block.matches("tunnel"), Verified::No, "{what}");
        assert_eq!(block.clear(), Ok(()), "{what}");
        assert_eq!(fake.with(|machine| machine.found.clone()), before, "{what}");
        assert_eq!(fake.with(|machine| machine.opened), 0, "{what}");
    }
    for (what, put) in theirs() {
        let (fake, block) = blocked();
        fake.with(|machine| put(&mut machine.found));
        let before = fake.with(|machine| machine.found.clone());
        let exists = Err(Error::AlreadyExists);
        assert_eq!(block.set("tunnel"), exists, "{what}");
        assert_eq!(block.refresh("tunnel"), exists, "{what}");
        assert_eq!(block.matches("tunnel"), Verified::No, "{what}");
        assert_eq!(fake.with(|machine| machine.found.clone()), before, "{what}");
    }
}

#[test]
fn an_error_leaves_the_block_and_is_never_a_yes() {
    let (fake, block) = blocked();
    let before = fake.with(|machine| machine.found.clone());
    for (step, refreshes, clears, answer) in [
        ("interfaces", false, true, Verified::Unknown),
        ("read", false, false, Verified::Unknown),
        ("replace", true, true, Verified::Yes),
        ("remove", true, false, Verified::Yes),
    ] {
        fake.with(|machine| machine.fails = step);
        if step != "remove" {
            assert_eq!(block.set("tunnel"), Err(Error::Closed), "{step}");
        }
        assert_eq!(block.refresh("tunnel").is_ok(), refreshes, "{step}");
        assert_eq!(block.matches("tunnel"), answer, "{step}");
        if !clears {
            assert_eq!(block.clear(), Err(Error::Closed), "{step}");
        }
        fake.with(|machine| machine.fails = "");
        assert_eq!(fake.with(|machine| machine.found.clone()), before, "{step}");
        assert_eq!(block.matches("tunnel"), Verified::Yes, "{step}");
    }
}

#[test]
fn a_block_that_could_not_be_made_leaves_no_session() {
    let fake = fake();
    let block = Block::new(fake.clone());
    fake.with(|machine| machine.fails = "replace");
    assert_eq!(block.set("tunnel"), Err(Error::Closed));
    assert_eq!(fake.with(|machine| machine.found.sessions.clone()), []);
    assert_eq!(block.matches("tunnel"), Verified::No);
}

#[test]
fn clearing_removes_the_block_and_its_session() {
    let (fake, block) = blocked();
    assert_eq!(block.is_there(), Ok(true));
    assert_eq!(block.clear(), Ok(()));
    assert_eq!(block.clear(), Ok(()));
    assert_eq!(block.is_there(), Ok(false));
    assert_eq!(block.matches("tunnel"), Verified::No);
    assert_eq!(filters(&fake), []);
    assert_eq!(fake.with(|machine| machine.found.sessions.clone()), []);
    assert_eq!(block.set("tunnel"), Ok(()));

    // One whose session has ended has nothing left to remove.
    fake.end_session(1002);
    fake.with(|machine| machine.fails = "remove");
    assert_eq!(block.clear(), Ok(()));
}

/// A hard permit of somebody else's at a transport layer, with `conditions`.
fn hard(conditions: &[(u128, i32, Value)]) -> FoundFilter {
    let condition = |(field, matching, value): &(u128, i32, Value)| Condition {
        field: *field,
        matching: *matching,
        value: *value,
    };
    FoundFilter {
        id: 9,
        provider: Some(8),
        sublayer: THEIR_LAYER,
        filter: Filter {
            layer: LAYERS[2],
            action: FWP_ACTION_PERMIT,
            flags: FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
            weight: None,
            conditions: conditions.iter().map(condition).collect(),
        },
    }
}

/// What a block answers beside `filter`.
fn beside(filter: FoundFilter) -> Verified {
    let (fake, block) = blocked();
    fake.with(|machine| machine.found.filters.push(filter));
    block.matches("tunnel")
}

// Security rule: a hard permit in a sublayer as heavy as ours overrules our
// block, so DNS that it lets out is not blocked.
#[test]
fn a_hard_permit_that_lets_dns_out_undoes_the_block() {
    let udp = (PROTOCOL, 0, Value::U8(17));
    for conditions in [
        vec![],
        vec![(PORT, 0, Value::U16(53))],
        vec![(PORT, 0, Value::U16(853)), udp],
        vec![(PORT, 0, Value::U16(443)), (PORT, 0, Value::U16(53))],
        vec![(PORT, 5, Value::Ports(1, 53))],
        vec![(PORT, 5, Value::Ports(853, 900))],
        // Conditions that are not understood.
        vec![(PORT, 1, Value::U16(443))],
        vec![(OTHER_FIELD, 0, Value::Other)],
        vec![(FLAGS, 6, Value::U32(2))],
        vec![(FLAGS, 0, Value::U32(1))],
        vec![(LOCAL, 0, Value::U64(CARD))],
        vec![(LOCAL, 0, Value::U64(TUNNEL)), (LOCAL, 0, Value::U64(TAP))],
        vec![(LOCAL, 1, Value::U64(TUNNEL))],
        vec![(PROTOCOL, 0, Value::U8(6))],
        vec![(PROTOCOL, 1, Value::U8(1))],
    ] {
        assert_eq!(beside(hard(&conditions)), Verified::No, "{conditions:?}");
    }
    let mut v6 = hard(&[]);
    v6.filter.layer = LAYERS[3];
    assert_eq!(beside(v6), Verified::No);
}

// What ordinary products install must not refuse full mode.
#[test]
fn a_permit_that_lets_no_dns_out_is_harmless() {
    for conditions in [
        vec![(PORT, 0, Value::U16(443))],
        vec![(PORT, 5, Value::Ports(54, 852))],
        vec![(PROTOCOL, 0, Value::U8(1))],
        vec![(FLAGS, 6, Value::U32(1))],
        vec![(FLAGS, 6, Value::U32(3))],
        vec![(LOCAL, 0, Value::U64(TUNNEL))],
        vec![
            (LOCAL, 0, Value::U64(TUNNEL)),
            (LOCAL, 0, Value::U64(SECOND)),
        ],
    ] {
        assert_eq!(beside(hard(&conditions)), Verified::Yes, "{conditions:?}");
    }
    let mut soft = hard(&[]);
    soft.filter.flags = 0;
    assert_eq!(beside(soft), Verified::Yes);
    let mut block = hard(&[]);
    block.filter.action = FWP_ACTION_BLOCK;
    assert_eq!(beside(block), Verified::Yes);
    // WireGuard's permit for its own program.
    for layer in &LAYERS[..2] {
        let mut connect = hard(&[(OTHER_FIELD, 0, Value::Other)]);
        connect.filter.layer = *layer;
        assert_eq!(beside(connect), Verified::Yes);
    }
    // A lighter sublayer is judged after our hard block.
    let (fake, block) = blocked();
    fake.with(|machine| {
        machine.found.filters.push(hard(&[]));
        machine.found.sublayers[0].weight = 0xfffe;
    });
    assert_eq!(block.matches("tunnel"), Verified::Yes);
}

// The identifiers are how Windows and a later version tell these objects.
#[test]
fn the_identifiers_never_change_and_tests_have_their_own() {
    assert_eq!(PRODUCT_PROVIDER, 0x6f3b1c2a_7e4d_4b19_9c55_0d1e2f3a4b08);
    assert_eq!(PRODUCT_SUBLAYER, 0x6f3b1c2a_7e4d_4b19_9c55_0d1e2f3a4b09);
    assert_eq!((PROVIDER, SUBLAYER), (TEST_PROVIDER, TEST_SUBLAYER));
    let all = [
        PRODUCT_PROVIDER,
        PRODUCT_SUBLAYER,
        TEST_PROVIDER,
        TEST_SUBLAYER,
    ];
    let mut unique = all.to_vec();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), all.len());
}

// Security rule: no test opens a session on a computer that may have the
// product in use.
#[test]
fn a_session_is_opened_on_a_github_runner_only() {
    let on_runner = std::env::var("RUNNER_ENVIRONMENT").as_deref() == Ok("github-hosted");
    if !on_runner {
        let windows = super::filter_engine::Windows;
        assert_eq!(windows.read().err(), Some(Error::Unsupported));
        assert!(windows.open().is_err());
    }
}

/// What a check of `block` for `tunnel` answers, and the reason it gives.
/// The reason must come with the verdict `matches` gives, and only when the
/// answer is not "yes".
fn reason(block: &Block<Fake>, tunnel: &str) -> (Verified, String) {
    let (verified, miss) = block.judge(tunnel);
    assert_eq!(verified, block.matches(tunnel), "{miss:?}");
    assert_eq!(verified == Verified::Yes, miss.is_none(), "{miss:?}");
    (
        verified,
        miss.map(|miss| miss.to_string()).unwrap_or_default(),
    )
}

// The log says which part of the check failed. The reason is for the log
// only: the verdict beside it is the one the check gives without it.
#[test]
fn each_reason_the_block_is_not_in_effect_is_named() {
    let no = |text: &str| (Verified::No, text.to_string());
    let none = Block::new(fake());
    assert_eq!(reason(&none, "tunnel"), no("this process holds no block"));

    let (fake, block) = blocked();
    assert_eq!(reason(&block, "tunnel"), (Verified::Yes, String::new()));
    assert_eq!(
        reason(&block, "second"),
        no("the block is for another tunnel")
    );
    assert_eq!(
        reason(&block, "gone"),
        no("it could not be read: not found")
    );
    for fails in ["read", "interfaces"] {
        fake.with(|machine| machine.fails = fails);
        let unknown = (
            Verified::Unknown,
            "it could not be read: closed".to_string(),
        );
        assert_eq!(reason(&block, "tunnel"), unknown, "{fails}");
    }

    let (fake, block) = blocked();
    fake.end_session(1001);
    assert_eq!(
        reason(&block, "tunnel"),
        no("the block's session has ended")
    );

    let (fake, block) = blocked();
    fake.with(|machine| {
        machine.found.filters.remove(0);
        let mut theirs = hard(&[]);
        theirs.sublayer = SUBLAYER;
        machine.found.filters.push(theirs);
    });
    assert_eq!(
        reason(&block, "tunnel"),
        no(
            "the block's filters are not as added: 1 missing or changed, 1 of \
            somebody else's under our identifiers; the provider and sublayer \
            are as added"
        )
    );
    let (fake, block) = blocked();
    fake.with(|machine| machine.found.has_provider = false);
    assert_eq!(
        reason(&block, "tunnel"),
        no(
            "the block's filters are not as added: 0 missing or changed, 0 of \
            somebody else's under our identifiers; the provider and sublayer \
            are not as added"
        )
    );

    let (fake, block) = blocked();
    fake.with(|machine| machine.interfaces[2] = interface(SECOND, 6, 0));
    assert_eq!(
        reason(&block, "tunnel"),
        no("interfaces the block lets through that are no longer tunnels: 1")
    );
}

// An overruling filter is named by the display names and the condition
// fields, never by a condition's value, which can be a path with a user's
// name in it.
#[test]
fn an_overruling_filter_is_named_without_its_values() {
    let (fake, block) = blocked();
    fake.with(|machine| {
        let names = &mut machine.found.names;
        names
            .sublayers
            .push((THEIR_LAYER, "Made-up guard".to_string()));
        names.filters.push((9, "Made-up permit".to_string()));
        machine.found.filters.push(hard(&[
            (PORT, 0, Value::U16(53)),
            (OTHER_FIELD, 0, Value::Other),
            (PROTOCOL, 0, Value::U8(17)),
        ]));
    });
    let expected = "a hard permit overrules it: sublayer \"Made-up guard\", filter \
                    \"Made-up permit\", layer OUTBOUND_TRANSPORT_V4, conditions \
                    [IP_REMOTE_PORT (0), d78e1e8786444ea59437d809ecefc971 (0), \
                    IP_PROTOCOL (0)]";
    assert_eq!(
        reason(&block, "tunnel"),
        (Verified::No, expected.to_string())
    );

    let (fake, block) = blocked();
    let mut v6 = hard(&[]);
    v6.filter.layer = LAYERS[3];
    fake.with(|machine| machine.found.filters.push(v6));
    let expected = "a hard permit overrules it: sublayer \"\", filter \"\", layer \
                    OUTBOUND_TRANSPORT_V6, conditions []";
    assert_eq!(
        reason(&block, "tunnel"),
        (Verified::No, expected.to_string())
    );
}

// Security rule: another vendor's names reach the log only as
// `foreign_name` makes them: no folder of a path, so no user's name, no line
// break that could forge a line, and no unbounded tail.
#[test]
fn an_overruling_filters_names_are_made_safe_for_the_log() {
    let (fake, block) = blocked();
    fake.with(|machine| {
        let names = &mut machine.found.names;
        let path = r"Permit C:\Users\Made Up Person\updater.exe";
        names.sublayers.push((THEIR_LAYER, path.to_string()));
        let forged = format!("Guard\nWARN forged line {}", "x".repeat(200));
        names.filters.push((9, forged));
        machine.found.filters.push(hard(&[]));
    });
    let (verified, why) = reason(&block, "tunnel");
    assert_eq!(verified, Verified::No);
    assert!(why.contains("sublayer \"Permit updater.exe\""), "{why}");
    assert!(
        !why.contains("Made Up Person") && !why.contains('\\'),
        "{why}"
    );
    assert!(
        !why.contains('\n') && why.contains("Guard?WARN forged"),
        "{why}"
    );
    assert!(why.len() < 200, "{why}");
}
